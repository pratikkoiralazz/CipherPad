(function () {
  const MAX_CIPHERTEXT_BASE64_BYTES = 2200;
  const MAX_QR_PAYLOAD_BYTES = 2900;
  const PHOTO_MAX_DIMENSIONS = [280, 240, 200, 160, 128, 96, 72, 48, 32, 24, 16];
  let deps = null;
  let pendingShare = null;
  let shareGeneration = 0;
  let scanner = null;
  let scannerRunning = false;
  let scannerStopRequested = false;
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

  function openSendModal() {
    byId('qr-send-modal').classList.remove('hidden');
    byId('qr-send-modal').classList.add('flex');
  }

  function closeSend() {
    shareGeneration++;
    pendingShare = null;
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

  function serializedPayload(payload) {
    const serialized = JSON.stringify(payload);
    return {
      serialized,
      size: new TextEncoder().encode(serialized).length
    };
  }

  function getItemTitle(type, item) {
    const title = type === 'note' ? item.title : type === 'password' ? item.service : item.name;
    return String(title || 'CipherPad item');
  }

  function canvasToBlob(canvas, mimeType) {
    return new Promise((resolve, reject) => {
      if (typeof canvas.toBlob === 'function') {
        canvas.toBlob(resolve, mimeType, 0.4);
        return;
      }

      try {
        fetch(canvas.toDataURL(mimeType, 0.4))
          .then((response) => response.blob())
          .then(resolve, reject);
      } catch (error) {
        reject(error);
      }
    });
  }

  async function compressPhoto(photo, key, salt) {
    const image = new Image();
    image.src = photo.dataUrl;
    await new Promise((resolve, reject) => {
      image.onload = resolve;
      image.onerror = () => reject(new Error('Could not decode the photo for transfer'));
    });

    const sourceWidth = image.naturalWidth || image.width;
    const sourceHeight = image.naturalHeight || image.height;
    if (!sourceWidth || !sourceHeight) throw new Error('Photo dimensions are invalid');
    const longestSide = Math.max(sourceWidth, sourceHeight);
    const dimensions = PHOTO_MAX_DIMENSIONS
      .map((dimension) => Math.min(dimension, longestSide))
      .filter((dimension, index, list) => list.indexOf(dimension) === index);

    for (const maxDimension of dimensions) {
      const scale = Math.min(1, maxDimension / Math.max(sourceWidth, sourceHeight));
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
      const transferItem = Object.assign({}, photo, {
        dataUrl,
        thumbUrl: '',
        mimeType,
        size: blob.size
      });
      const encrypted = await deps.crypto.encryptObject(key, transferItem);
      if (new TextEncoder().encode(encrypted.data).length > MAX_CIPHERTEXT_BASE64_BYTES) continue;

      const payload = await createPayload('photo', photo, transferItem, encrypted, salt);
      const encoded = serializedPayload(payload);
      if (encoded.size <= MAX_QR_PAYLOAD_BYTES) {
        return Object.assign(encoded, { photoWidth: width, photoHeight: height, mimeType });
      }
    }

    throw new Error('This photo is still too large for one QR code after compression. Try a simpler or smaller photo.');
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
    status.textContent = 'Encrypting for a single QR code...';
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
      let encoded;
      if (type === 'photo') {
        encoded = await compressPhoto(item, key, salt);
      } else {
        const encrypted = await deps.crypto.encryptObject(key, item);
        const payload = await createPayload(type, item, item, encrypted, salt);
        encoded = serializedPayload(payload);
        if (encoded.size > MAX_QR_PAYLOAD_BYTES) {
          throw new Error('This item is too large for one QR code. Shorten it and try again.');
        }
      }
      if (generation !== shareGeneration) return;

      renderQr(encoded.serialized);
      byId('qr-send-meta').textContent = `${getItemTitle(type, item)} · ${encoded.size.toLocaleString()} bytes`;
      const photoDetails = type === 'photo' ? ` · ${encoded.photoWidth}×${encoded.photoHeight} ${encoded.mimeType}` : '';
      status.textContent = `Single static QR · ${encoded.size.toLocaleString()} bytes${photoDetails}`;
      button.textContent = 'Regenerate QR';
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

    shareGeneration++;
    pendingShare = { type, item };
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

  function resetReceiveState() {
    receivedPayload = null;
    decryptedItem = null;
    decodedPackage = null;
    byId('qr-master-secret').value = '';
    byId('qr-receive-preview').classList.add('hidden');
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
    const payloadSize = new TextEncoder().encode(JSON.stringify(payload)).length;
    if (payloadSize > MAX_QR_PAYLOAD_BYTES ||
        deps.crypto.base64ToBuf(payload.iv).length !== 12 ||
        deps.crypto.base64ToBuf(payload.salt).length !== 16 ||
        payload.ciphertext.length > 12 * 1024 * 1024 ||
        (payload.type === 'photo' && payload.ciphertext.length > MAX_CIPHERTEXT_BASE64_BYTES)) {
      throw new Error('QR transfer size or encryption metadata is invalid');
    }
    receivedPayload = payload;
    setReceiveStatus('QR scanned. Enter the sender’s Master PIN or passphrase.');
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
          if (receivedPayload) return;
          try {
            const payload = JSON.parse(decodedText);
            lockPackage(payload);
            stopScanner();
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
      setReceiveStatus('Camera ready · point at the sender’s single QR code');
    } catch (error) {
      scanner = null;
      scannerRunning = false;
      scannerStopRequested = false;
      setReceiveStatus(`Camera unavailable: ${error.message || 'permission denied'}`);
    }
  }

  async function decryptReceived() {
    if (!receivedPayload) {
      deps.toast('Scan a QR transfer first', 'error');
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
