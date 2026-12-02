(function () {
  const DAY_MS = 24 * 60 * 60 * 1000;
  const RETENTION_MS = 30 * DAY_MS;
  const TRASHABLE_TYPES = new Set(['note', 'password', 'photo']);

  window.TrashManager = {
    retentionMs: RETENTION_MS,
    isTrashable(type) {
      return TRASHABLE_TYPES.has(type);
    },
    isExpired(deletedAt, now = Date.now()) {
      return Number.isFinite(deletedAt) && now - deletedAt >= RETENTION_MS;
    },
    daysRemaining(deletedAt, now = Date.now()) {
      return Math.max(0, Math.ceil((deletedAt + RETENTION_MS - now) / DAY_MS));
    },
    async softDelete(item, key, cryptoApi, db) {
      if (!item || !TRASHABLE_TYPES.has(item.type)) throw new Error('Unsupported trash item type');
      const deleted = Object.assign({}, item.value, { deletedAt: Date.now() });
      const payload = await cryptoApi.encryptObject(key, deleted);
      await db.putItem({ id: item.id, type: item.type, updatedAt: Date.now(), payload });
      return deleted;
    },
    async restore(item, key, cryptoApi, db) {
      if (!item || !TRASHABLE_TYPES.has(item.type)) throw new Error('Unsupported trash item type');
      const restored = Object.assign({}, item.value);
      delete restored.deletedAt;
      const payload = await cryptoApi.encryptObject(key, restored);
      await db.putItem({ id: item.id, type: item.type, updatedAt: Date.now(), payload });
      return restored;
    }
  };
})();
