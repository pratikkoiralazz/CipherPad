(function () {
  const CHUNK_SIZE = 2000;
  const MAX_TEXT_FRAMES = 10;
  const SPEEDS = { slow: 333, normal: 167, fast: 83 };
  let deps = null;
  let animationTimer = null;
  let animationFrames = [];
  let animationIndex = 0;
  let paused = false;
  let scanner = null;
  let scannerRunning = false;
  let scannerStopRequested = false;
  let receivedChunks = new Map();
  let totalChunks = 0;
  let receivedPayload = null;
  let decryptedItem = null;
  let decodedPackage = null;

  function byId(id) {
    return document.getElementById(id);
  }

  function bytesToBase64(bytes) {
    return deps.crypto.bufToBase64(bytes);
  }

  function encodeText(text) {
    return bytesToBase64(new TextEncoder().encode(text));
  }

  function decodeText(base64) {
    return new TextDecoder().decode(deps.crypto.base64ToBuf(base64));
  }

  async function digestBase64(base64) {
    const digest = await crypto.subtle.digest('SHA-256', deps.crypto.base64ToBuf(base64));
    return bytesToBase64(digest);
  }

  function renderQr(text) {
    const target = byId('qr-send-code');
    target.replaceChildren();
    if (!window.QRCode) throw new Error('QR generator is unavailable. Reconnect once to cache the offline library.');
    const size = Math.min(384, Math.max(200, window.innerWidth - 72));
    new QRCode(target, {
      text,
      width: size,
      height: size,
      correctLevel: QRCode.CorrectLevel.M
    });
  }

  function closeSend() {
    if (animationTimer) clearInterval(animationTimer);
    animationTimer = null;
    animationFrames = [];
    paused = false;
    byId('qr-send-code').replaceChildren();
    byId('qr-send-modal').classList.add('hidden');
    byId('qr-send-modal').classList.remove('flex');
  }

  function drawAnimationFrame() {
    if (!animationFrames.length || paused) return;
    const frame = animationFrames[animationIndex];
    renderQr(frame);
    byId('qr-send-frame-count').textContent =
      `Frame ${animationIndex + 1}/${animationFrames.length} · ${byId('qr-send-meta').dataset.size}`;
    animationIndex = (animationIndex + 1) % animationFrames.length;
  }

  function setAnimationSpeed() {
    if (!animationFrames.length) return;
    if (animationTimer) clearInterval(animationTimer);
    animationTimer = setInterval(drawAnimationFrame, SPEEDS[byId('qr-speed-select').value] || SPEEDS.normal);
  }

  function openSendModal() {
    byId('qr-send-modal').classList.remove('hidden');
    byId('qr-send-modal').classList.add('flex');
  }

  async function compressPhoto(photo) {
    const image = new Image();
    image.src = photo.dataUrl;
    await new Promise((resolve, reject) => {
      image.onload = resolve;
      image.onerror = () => reject(new Error('Could not decode the photo for transfer'));
    });

    const width = Math.min(image.naturalWidth || image.width, 1080);
    const height = Math.max(1, Math.round(image.height * width / image.width));
    const canvas = document.createElement('canvas');
    canvas.width = width;
    canvas.height = height;
    const context = canvas.getContext('2d');
    if (!context) throw new Error('Canvas is unavailable for photo compression');
    context.drawImage(image, 0, 0, width, height);

    const webp = canvas.toDataURL('image/webp', 0.75);
    const dataUrl = webp.startsWith('data:image/webp,')
      ? webp
      : canvas.toDataURL('image/jpeg', 0.75);
    const blob = await (await fetch(dataUrl)).blob();
    return Object.assign({}, photo, {
      dataUrl,
      thumbUrl: '',
      mimeType: blob.type || 'image/jpeg',
      size: blob.size
    });
  }

  async function share(type, item) {
    try {
      if (!deps.state.cryptoKey || !deps.state.authMeta) throw new Error('Unlock the vault before sharing');
      const transferItem = type === 'photo' ? await compressPhoto(item) : item;
      const encrypted = await deps.crypto.encryptObject(deps.state.cryptoKey, transferItem);
      const title = type === 'note' ? item.title : type === 'password' ? item.service : item.name;
      const payload = {
        type,
        title: String(title || 'CipherPad item'),
        mimeType: type === 'photo' ? transferItem.mimeType : '',
        ciphertext: encrypted.data,
        iv: encrypted.iv,
        salt: deps.state.authMeta.salt,
        sha256: await digestBase64(encrypted.data)
      };
      const serialized = JSON.stringify(payload);
      const size = new TextEncoder().encode(serialized).length;
      const encoded = size > 800 ? encodeText(serialized) : '';
      const total = encoded ? Math.ceil(encoded.length / CHUNK_SIZE) : 0;
      if (type !== 'photo' && total > MAX_TEXT_FRAMES) {
        throw new Error(`This ${type} is too large for the 10-frame limit. Shorten it and try again.`);
      }

      byId('qr-send-meta').textContent = `${payload.title} · ${size.toLocaleString()} bytes`;
      byId('qr-send-meta').dataset.size = `${size.toLocaleString()} bytes`;
      byId('qr-animation-controls').classList.add('hidden');
      byId('qr-animation-controls').classList.remove('flex');
      byId('qr-send-frame-count').textContent = '';
      openSendModal();

      if (size <= 800) {
        renderQr(serialized);
        byId('qr-send-frame-count').textContent = `Single frame · ${size.toLocaleString()} bytes`;
        return;
      }

      animationFrames = [];
      for (let index = 0; index < total; index++) {
        animationFrames.push(`${index + 1}/${total}|${encoded.slice(index * CHUNK_SIZE, (index + 1) * CHUNK_SIZE)}`);
      }
      animationIndex = 0;
      paused = false;
      byId('qr-pause-btn').textContent = 'Pause';
      byId('qr-animation-controls').classList.remove('hidden');
      byId('qr-animation-controls').classList.add('flex');
      drawAnimationFrame();
      setAnimationSpeed();
    } catch (error) {
      deps.toast(error.message || 'Could not create QR transfer', 'error');
    }
  }

  function setReceiveStatus(text) {
    byId('qr-receive-status').textContent = text;
  }

  function setProgress(received, total) {
    const percent = total ? Math.floor((received / total) * 100) : 0;
    byId('qr-receive-progress').style.width = `${percent}%`;
  }

  function resetReceiveState() {
    receivedChunks = new Map();
    totalChunks = 0;
    receivedPayload = null;
    decryptedItem = null;
    decodedPackage = null;
    byId('qr-master-secret').value = '';
    byId('qr-receive-preview').classList.add('hidden');
    byId('qr-receive-progress').style.width = '0%';
    setReceiveStatus('0 frames received');
  }

  async function stopScanner() {
    if (!scanner) return;
    if (!scannerRunning) {
      scannerStopRequested = true;
      return;
    }
    try {
      await scanner.stop();
    } catch (error) {
      deps.toast(`Could not stop camera scanner: ${error.message}`, 'error');
    }
    scannerRunning = false;
    scanner = null;
    scannerStopRequested = false;
  }

  function lockPackage(payload) {
    if (!payload || !['note', 'password', 'photo'].includes(payload.type) ||
        typeof payload.ciphertext !== 'string' || typeof payload.iv !== 'string' ||
        typeof payload.salt !== 'string' || typeof payload.sha256 !== 'string' ||
        typeof payload.title !== 'string' || typeof payload.mimeType !== 'string') {
      throw new Error('QR data is not a supported CipherPad transfer');
    }
    if (deps.crypto.base64ToBuf(payload.iv).length !== 12 ||
        deps.crypto.base64ToBuf(payload.salt).length !== 16 ||
        payload.ciphertext.length > 12 * 1024 * 1024) {
      throw new Error('QR transfer size or encryption metadata is invalid');
    }
    receivedPayload = payload;
    setProgress(1, 1);
    setReceiveStatus('Transfer locked in. Enter the sender’s Master PIN or passphrase.');
  }

  function acceptDecoded(text) {
    if (text.trim().startsWith('{')) {
      lockPackage(JSON.parse(text));
      stopScanner();
      return;
    }

    const match = text.match(/^(\d+)\/(\d+)\|([\s\S]+)$/);
    if (!match) return;
    const index = Number(match[1]);
    const total = Number(match[2]);
    if (!Number.isSafeInteger(index) || !Number.isSafeInteger(total) ||
        total < 1 || total > 10000 || index < 1 || index > total || match[3].length > CHUNK_SIZE) {
      throw new Error('Invalid QR transfer frame');
    }
    if (totalChunks && totalChunks !== total) {
      receivedChunks.clear();
      setProgress(0, total);
    }
    totalChunks = total;
    receivedChunks.set(index, match[3]);
    setProgress(receivedChunks.size, totalChunks);
    setReceiveStatus(`${receivedChunks.size} / ${totalChunks} frames received`);
    if (receivedChunks.size !== totalChunks) return;

    let encoded = '';
    for (let part = 1; part <= totalChunks; part++) {
      if (!receivedChunks.has(part)) return;
      encoded += receivedChunks.get(part);
    }
    lockPackage(JSON.parse(decodeText(encoded)));
    stopScanner();
  }

  async function startReceive() {
    resetReceiveState();
    scannerStopRequested = false;
    byId('qr-receive-modal').classList.remove('hidden');
    byId('qr-receive-modal').classList.add('flex');
    if (!window.Html5Qrcode) {
      setReceiveStatus('QR scanner is unavailable. Reconnect once to cache the offline library.');
      return;
    }

    try {
      scanner = new Html5Qrcode('qr-reader');
      const config = { fps: 10, qrbox: { width: 250, height: 250 } };
      await scanner.start(
        { facingMode: 'environment' },
        config,
        (decodedText) => {
          try {
            acceptDecoded(decodedText);
          } catch (error) {
            setReceiveStatus(error.message || 'Could not read QR transfer');
          }
        },
        () => {}
      );
      scannerRunning = true;
      if (scannerStopRequested || byId('qr-receive-modal').classList.contains('hidden')) {
        await stopScanner();
        return;
      }
      setReceiveStatus('Camera ready · point at the sender’s QR code');
    } catch (error) {
      scanner = null;
      scannerRunning = false;
      scannerStopRequested = false;
      setReceiveStatus(`Camera unavailable: ${error.message || 'permission denied'}`);
    }
  }

  async function decryptReceived() {
    if (!receivedPayload) {
      deps.toast('Scan a complete QR transfer first', 'error');
      return;
    }
    const secret = byId('qr-master-secret').value;
    if (!secret) {
      deps.toast('Enter the sender’s Master PIN or passphrase', 'error');
      return;
    }
    try {
      const actualHash = await digestBase64(receivedPayload.ciphertext);
      if (actualHash !== receivedPayload.sha256) throw new Error('QR transfer integrity check failed');
      const key = await deps.crypto.deriveKey(secret, receivedPayload.salt);
      decryptedItem = await deps.crypto.decryptObject(key, {
        iv: receivedPayload.iv,
        data: receivedPayload.ciphertext
      });
      decodedPackage = receivedPayload;
      byId('qr-preview-title').textContent = `${receivedPayload.type[0].toUpperCase()}${receivedPayload.type.slice(1)} · ${receivedPayload.title}`;
      const details = receivedPayload.type === 'note'
        ? decryptedItem.content
        : receivedPayload.type === 'password'
        ? `Service: ${decryptedItem.service}\nUsername: ${decryptedItem.username}`
        : `${decryptedItem.name}\n${receivedPayload.mimeType || decryptedItem.mimeType || 'Photo'}`;
      byId('qr-preview-details').textContent = details || '(No preview text)';
      byId('qr-receive-preview').classList.remove('hidden');
      setReceiveStatus('Hash verified and item decrypted successfully.');
    } catch (error) {
      decryptedItem = null;
      byId('qr-receive-preview').classList.add('hidden');
      setReceiveStatus(error.message || 'Could not decrypt transfer. Check the Master PIN.');
    }
  }

  async function saveReceived() {
    if (!decryptedItem || !decodedPackage) return;
    try {
      await deps.saveImported(decodedPackage.type, decryptedItem);
      deps.toast('Encrypted transfer saved to this vault', 'success');
      await closeReceive();
    } catch (error) {
      deps.toast(error.message || 'Could not save transferred item', 'error');
    }
  }

  async function closeReceive() {
    await stopScanner();
    byId('qr-receive-modal').classList.add('hidden');
    byId('qr-receive-modal').classList.remove('flex');
    byId('qr-reader').replaceChildren();
    resetReceiveState();
  }

  window.QrTransfer = {
    configure(options) {
      deps = options;
      byId('close-qr-send-btn').addEventListener('click', closeSend);
      byId('qr-pause-btn').addEventListener('click', () => {
        paused = !paused;
        byId('qr-pause-btn').textContent = paused ? 'Resume' : 'Pause';
        if (!paused) drawAnimationFrame();
      });
      byId('qr-speed-select').addEventListener('change', setAnimationSpeed);
      byId('close-qr-receive-btn').addEventListener('click', closeReceive);
      byId('qr-decrypt-btn').addEventListener('click', decryptReceived);
      byId('qr-save-item-btn').addEventListener('click', saveReceived);
    },
    share,
    startReceive,
    closeReceive,
    stopSend: closeSend
  };
})();
