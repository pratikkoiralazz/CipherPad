(function () {
  const DEFAULT_ALBUMS = ['Personal', 'Documents & IDs', 'Receipts', 'PDFs'];

  function normalizeAlbums(albums) {
    if (!Array.isArray(albums) || !albums.every((album) => typeof album === 'string')) {
      throw new Error('Stored photo album list is invalid');
    }
    return Array.from(new Set(['Personal', ...albums.map((album) => album.trim()).filter(Boolean)]));
  }

  function validateName(raw, albums, excludedName) {
    const name = String(raw || '').trim();
    if (!name || name.length > 40) throw new Error('Album names must be 1 to 40 characters');
    if (name.toLocaleLowerCase() !== String(excludedName || '').toLocaleLowerCase() &&
        albums.some((album) => album.toLocaleLowerCase() === name.toLocaleLowerCase())) {
      throw new Error('An album with that name already exists');
    }
    return name;
  }

  window.PhotoAlbumManager = {
    defaults: DEFAULT_ALBUMS.slice(),
    load: normalizeAlbums,
    add(albums, rawName) {
      const currentAlbums = normalizeAlbums(albums);
      const name = validateName(rawName, currentAlbums);
      return currentAlbums.concat(name);
    },
    rename(albums, oldName, rawName) {
      if (oldName === 'Personal') throw new Error('The Personal album cannot be renamed');
      const currentAlbums = normalizeAlbums(albums);
      if (!currentAlbums.includes(oldName)) throw new Error('Album no longer exists');
      const name = validateName(rawName, currentAlbums, oldName);
      return currentAlbums.map((album) => album === oldName ? name : album);
    },
    remove(albums, name) {
      if (name === 'Personal') throw new Error('The Personal album cannot be deleted');
      const currentAlbums = normalizeAlbums(albums);
      if (!currentAlbums.includes(name)) throw new Error('Album no longer exists');
      return currentAlbums.filter((album) => album !== name);
    }
  };
})();
