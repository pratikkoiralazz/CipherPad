(function () {
  const MAX_QR_PAYLOAD_BYTES = 2900;
  const QR_CHUNK_SIZE = 2600;
  const MAX_QR_FRAME_BYTES = 2800;
  const MAX_TRANSFER_FRAMES = 10000;
  const PHOTO_MAX_DIMENSION = 1080;
  const PHOTO_QUALITY = 0.75;
  const SPEEDS = { slow: 333, normal: 167, fast: 83 };
  let deps = null;
  let pendingShare = null;
  let shareGeneration = 0;
  let animationTimer = null;
  let animationFrames = [];
  let animationIndex = 0;
  let paused = false;
  let scanner = null;
  let scannerRunning = false;
  let scannerStopRequested = false;
  let receivedChunks = new Map();
  let receivedTransferId = null;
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

  async function digestBase64(base64) {
    const digest = await crypto.subtle.digest('SHA-256', deps.crypto.base64ToBuf(base64));
    return bytesToBase64(digest);
  }

  function stringifyPayload(payload) {
    return JSON.stringify(payload).replace(/[\u007f-\uffff]/g, (character) =>
      `\\u${character.charCodeAt(0).toString(16).padStart(4, '0')}`
    );
  }

  function renderQr(text) {
    const target = byId('qr-send-code');
    target.replaceChildren();
    if (!window.QRCode) throw new Error('QR generator is unavailable. Reconnect once to cache the offline library.');
    new QRCode(target, {
      text,
      width: 300,
      height: 300,
      correctLevel: QRCode.CorrectLevel.L
    });
  }

  function drawAnimationFrame() {
    if (!animationFrames.length || paused) return;
    renderQr(animationFrames[animationIndex]);
    byId('qr-send-frame-count').textContent =
      `Frame ${animationIndex + 1}/${animationFrames.length} · ${byId('qr-send-meta').dataset.size}`;
    animationIndex = (animationIndex + 1) % animationFrames.length;
  }

  function setAnimationSpeed() {
    if (!animationFrames.length) return;
    if (animationTimer) clearInterval(animationTimer);
    animationTimer = setInterval(drawAnimationFrame, SPEEDS[byId('qr-speed-select').value] || SPEEDS.normal);
  }

  function resetAnimation() {
    if (animationTimer) clearInterval(animationTimer);
    animationTimer = null;
    animationFrames = [];
    animationIndex = 0;
    paused = false;
    byId('qr-animation-controls').classList.add('hidden');
    byId('qr-animation-controls').classList.remove('flex');
    byId('qr-send-frame-count').textContent = '';
  }

  function openSendModal() {
    byId('qr-send-modal').classList.remove('hidden');
    byId('qr-send-modal').classList.add('flex');
  }

  function closeSend() {
    shareGeneration++;
    pendingShare = null;
    resetAnimation();
    byId('qr-send-code').replaceChildren();
    byId('qr-send-master-secret').value = '';
    byId('generate-qr-btn').disabled = false;
    byId('generate-qr-btn').textContent = 'Generate QR';
    byId('qr-send-status').textContent = '';
    byId('qr-send-modal').classList.add('hidden');
    byId('qr-send-modal').classList.remove('flex');
  }

  function createPayload(type, item, transferItem, encrypted, salt) {
    const title = type === 'note' ? item.title : type === 'password' ? item.service : item.name;
    return digestBase64(encrypted.data).then((sha256) => ({
      type,
      title: String(title || 'CipherPad item'),
      mimeType: type === 'photo' ? transferItem.mimeType : '',
      ciphertext: encrypted.data,
      iv: encrypted.iv,
      salt,
      sha256
    }));
  }

  function getItemTitle(type, item) {
    const title = type === 'note' ? item.title : type === 'password' ? item.service : item.name;
    return String(title || 'CipherPad item');
  }

  function canvasToBlob(canvas, mimeType) {
    return new Promise((resolve, reject) => {
      if (typeof canvas.toBlob === 'function') {
        canvas.toBlob(resolve, mimeType, PHOTO_QUALITY);
        return;
      }

      try {
        fetch(canvas.toDataURL(mimeType, PHOTO_QUALITY))
          .then((response) => response.blob())
          .then(resolve, reject);
      } catch (error) {
        reject(error);
      }
    });
  }

  async function compressPhoto(photo) {
    const image = new Image();
    image.src = photo.dataUrl;
    await new Promise((resolve, reject) => {
      image.onload = resolve;
      image.onerror = () => reject(new Error('Could not decode the photo for transfer'));
    });

    const sourceWidth = image.naturalWidth || image.width;
    const sourceHeight = image.naturalHeight || image.height;
    if (!sourceWidth || !sourceHeight) throw new Error('Photo dimensions are invalid');

    const scale = Math.min(1, PHOTO_MAX_DIMENSION / Math.max(sourceWidth, sourceHeight));
    const width = Math.max(1, Math.round(sourceWidth * scale));
    const height = Math.max(1, Math.round(sourceHeight * scale));
    const canvas = document.createElement('canvas');
    canvas.width = width;
    canvas.height = height;
    const context = canvas.getContext('2d');
    if (!context) throw new Error('Canvas is unavailable for photo compression');
    context.drawImage(image, 0, 0, width, height);

    let blob = await canvasToBlob(canvas, 'image/webp').catch(() => null);
    if (!blob || blob.type.toLowerCase() !== 'image/webp') {
      blob = await canvasToBlob(canvas, 'image/jpeg').catch(() => null);
    }
    if (!blob || !['image/webp', 'image/jpeg'].includes(blob.type.toLowerCase())) {
      throw new Error('This browser could not encode the photo as WebP or JPEG');
    }

    const mimeType = blob.type.toLowerCase();
    const dataUrl = `data:${mimeType};base64,${bytesToBase64(new Uint8Array(await blob.arrayBuffer()))}`;
    return Object.assign({}, photo, {
      dataUrl,
      thumbUrl: '',
      mimeType,
      size: blob.size
    });
  }

  function splitPhotoPayload(serialized, transferId) {
    const total = Math.ceil(serialized.length / QR_CHUNK_SIZE);
    if (total > MAX_TRANSFER_FRAMES) {
      throw new Error('This photo exceeds the supported QR transfer size for this device.');
    }

    const frames = [];
    for (let index = 0; index < total; index++) {
      const chunk = serialized.slice(index * QR_CHUNK_SIZE, (index + 1) * QR_CHUNK_SIZE);
      const frame = `CP1:${transferId}:${index + 1}/${total}|${chunk}`;
      if (new TextEncoder().encode(frame).length > MAX_QR_FRAME_BYTES) {
        throw new Error('Photo QR frame exceeds the supported code capacity');
      }
      frames.push(frame);
    }
    return frames;
  }

  async function generateQr() {
    if (!pendingShare) return;
    const generation = ++shareGeneration;
    const { type, item } = pendingShare;
    const button = byId('generate-qr-btn');
    const status = byId('qr-send-status');
    const secret = byId('qr-send-master-secret').value;
    if (!secret) {
      deps.toast('Enter your Master PIN or passphrase to generate the transfer QR', 'error');
      return;
    }

    button.disabled = true;
    button.textContent = 'Generating...';
    status.textContent = 'Encrypting for QR transfer...';
    resetAnimation();
    byId('qr-send-code').replaceChildren();

    try {
      const authMeta = deps.state.authMeta;
      if (!authMeta || !authMeta.salt || !authMeta.verifier) {
        throw new Error('Vault authentication data is unavailable');
      }
      if (await deps.crypto.hashSecret(secret, authMeta.salt) !== authMeta.verifier) {
        throw new Error('Master PIN or passphrase does not match this vault');
      }
      const salt = bytesToBase64(deps.crypto.randomBytes(16));
      const key = await deps.crypto.deriveKey(secret, salt);
      const transferItem = type === 'photo' ? await compressPhoto(item) : item;
      const encrypted = await deps.crypto.encryptObject(key, transferItem);
      const payload = await createPayload(type, item, transferItem, encrypted, salt);
      const serialized = stringifyPayload(payload);
      const size = new TextEncoder().encode(serialized).length;
      if (generation !== shareGeneration) return;

      byId('qr-send-meta').textContent = `${getItemTitle(type, item)} · ${size.toLocaleString()} bytes`;
      byId('qr-send-meta').dataset.size = `${size.toLocaleString()} bytes`;
      button.textContent = 'Regenerate QR';

      if (type !== 'photo' || size <= MAX_QR_PAYLOAD_BYTES) {
        if (size > MAX_QR_PAYLOAD_BYTES) {
          throw new Error(`This ${type} is too large for one QR code. Shorten it and try again.`);
        }
        renderQr(serialized);
        byId('qr-send-frame-count').textContent = `Single static QR · ${size.toLocaleString()} bytes`;
        status.textContent = `Single static QR · ${size.toLocaleString()} bytes`;
        return;
      }

      animationFrames = splitPhotoPayload(serialized, payload.salt);
      animationIndex = 0;
      paused = false;
      byId('qr-pause-btn').textContent = 'Pause';
      byId('qr-animation-controls').classList.remove('hidden');
      byId('qr-animation-controls').classList.add('flex');
      status.textContent = `Photo transfer · ${animationFrames.length} frames · ${size.toLocaleString()} bytes`;
      drawAnimationFrame();
      setAnimationSpeed();
    } catch (error) {
      if (generation !== shareGeneration) return;
      status.textContent = error.message || 'Could not create QR transfer';
      deps.toast(status.textContent, 'error');
    } finally {
      if (generation === shareGeneration) button.disabled = false;
    }
  }

  async function share(type, item) {
    if (!deps.state.cryptoKey) {
      deps.toast('Unlock the vault before sharing', 'error');
      return;
    }
    if (!['note', 'password', 'photo'].includes(type) || !item) {
      deps.toast('This item cannot be shared by QR', 'error');
      return;
    }
    if (type === 'photo' && item.mimeType === 'application/pdf') {
      deps.toast('PDF transfers are not supported by QR sharing', 'error');
      return;
    }

    shareGeneration++;
    pendingShare = { type, item };
    resetAnimation();
    byId('qr-send-code').replaceChildren();
    byId('qr-send-meta').textContent = getItemTitle(type, item);
    byId('qr-send-master-secret').value = '';
    byId('generate-qr-btn').disabled = false;
    byId('generate-qr-btn').textContent = 'Generate QR';
    byId('qr-send-status').textContent = 'Enter your Master PIN or passphrase to create a fresh encrypted QR.';
    openSendModal();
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
    receivedTransferId = null;
    totalChunks = 0;
    receivedPayload = null;
    decryptedItem = null;
    decodedPackage = null;
    byId('qr-master-secret').value = '';
    byId('qr-receive-preview').classList.add('hidden');
    setProgress(0, 0);
    setReceiveStatus('No QR scanned yet.');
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
        payload.ciphertext.length > QR_CHUNK_SIZE * MAX_TRANSFER_FRAMES) {
      throw new Error('QR transfer size or encryption metadata is invalid');
    }
    receivedPayload = payload;
    setProgress(1, 1);
    setReceiveStatus('Transfer locked in. Enter the sender’s Master PIN or passphrase.');
  }

  function acceptDecoded(text) {
    if (receivedPayload) return;
    if (text.trim().startsWith('{')) {
      lockPackage(JSON.parse(text));
      stopScanner();
      return;
    }

    const match = text.match(/^CP1:([A-Za-z0-9+/=]+):(\d+)\/(\d+)\|([\s\S]+)$/);
    if (!match) return;
    const transferId = match[1];
    const index = Number(match[2]);
    const total = Number(match[3]);
    const chunk = match[4];
    if (!Number.isSafeInteger(index) || !Number.isSafeInteger(total) ||
        total < 1 || total > MAX_TRANSFER_FRAMES || index < 1 || index > total ||
        chunk.length > QR_CHUNK_SIZE || new TextEncoder().encode(text).length > MAX_QR_FRAME_BYTES) {
      throw new Error('Invalid QR transfer frame');
    }
    if (receivedTransferId !== transferId || (totalChunks && totalChunks !== total)) {
      receivedChunks.clear();
      receivedTransferId = transferId;
      totalChunks = total;
      setProgress(0, total);
    }
    totalChunks = total;
    receivedChunks.set(index, chunk);
    setProgress(receivedChunks.size, totalChunks);
    setReceiveStatus(`${receivedChunks.size} / ${totalChunks} frames received`);
    if (receivedChunks.size !== totalChunks) return;

    let serialized = '';
    for (let part = 1; part <= totalChunks; part++) {
      if (!receivedChunks.has(part)) return;
      serialized += receivedChunks.get(part);
    }
    lockPackage(JSON.parse(serialized));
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
      byId('generate-qr-btn').addEventListener('click', generateQr);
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
