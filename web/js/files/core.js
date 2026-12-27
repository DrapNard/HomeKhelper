// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { hostFilesystemElevationActive } from '../admin/security.js';
import { json } from '../core/api.js';
import { hostAccessTokenKey, state } from '../core/state.js';
import { filePath } from './actions.js';
import { renderFileBrowser } from './browser.js';
import { errorMessage, toast } from '../shell/router.js';

export function resolveVolumePath(volumeRoot, relativePath = '') {
  const rel = String(relativePath || '').replace(/^\/+|\/+$/g, '');
  if (!rel) return volumeRoot;
  return volumeRoot === '/' ? `/${rel}` : `${volumeRoot}/${rel}`;
}

export async function fileOperation(operation, input = {}) {
  if (state.activeVolumeRoot) {
    const endpointMap = {
      list: '/api/v1/files/shared/list',
      read_text: '/api/v1/files/shared/read_text',
      write_text: '/api/v1/files/shared/write_text',
      write_binary: '/api/v1/files/shared/write_binary',
      read_chunk: '/api/v1/files/shared/read_chunk',
      mkdir: '/api/v1/files/shared/mkdir',
      rename: '/api/v1/files/shared/rename',
      remove: '/api/v1/files/shared/delete',
      set_folder_appearance: '/api/v1/files/shared/set_folder_appearance',
    };
    const url = endpointMap[operation];
    if (!url) {
      throw new Error(`Operation "${operation}" is not supported on this volume.`);
    }
    const payload = {
      ...input,
      path: resolveVolumePath(state.activeVolumeRoot, input.path),
    };
    if (operation === 'rename' && input.destination !== undefined) {
      payload.destination = resolveVolumePath(state.activeVolumeRoot, input.destination);
    }
    return json(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(payload),
    });
  }
  return json(`/api/v1/plugins/files.core/operations/${operation}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(input),
  });
}

export function fileIconName(entry) {
  if (entry.directory) return 'folder';
  const extension = entry.name.split('.').pop()?.toLocaleLowerCase();
  if (['png', 'jpg', 'jpeg', 'gif', 'webp', 'svg'].includes(extension)) return 'image';
  if (['zip', 'gz', 'xz', 'tar', '7z'].includes(extension)) return 'archive';
  if (
    ['rs', 'js', 'ts', 'json', 'toml', 'yaml', 'yml', 'html', 'css', 'py', 'sh'].includes(extension)
  )
    return 'code';
  if (
    [
      'txt',
      'md',
      'pdf',
      'doc',
      'docx',
      'csv',
      'tsv',
      'xls',
      'xlsx',
      'ppt',
      'pptx',
      'odt',
      'ods',
      'odp',
    ].includes(extension)
  )
    return 'document';
  return 'file';
}

export function displayBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 1024) return `${bytes || 0} B`;
  const units = ['KiB', 'MiB', 'GiB'];
  let value = bytes;
  let unit = -1;
  do {
    value /= 1024;
    unit += 1;
  } while (value >= 1024 && unit < units.length - 1);
  return `${value.toFixed(value >= 10 ? 0 : 1)} ${units[unit]}`;
}

export async function downloadManagedFile(path, name) {
  const chunkBytes = 1024 * 1024;
  const maximumBytes = 512 * 1024 * 1024;
  const chunks = [];
  let expectedSize;
  let offset = 0;
  do {
    const result = await fileOperation('read_chunk', { path, offset, limit: chunkBytes });
    if (!Number.isSafeInteger(result.size) || result.size < 0 || result.size > maximumBytes) {
      throw new Error('Browser downloads are limited to 512 MiB.');
    }
    if (expectedSize !== undefined && result.size !== expectedSize) {
      throw new Error('File size changed during download. Retry after the file stops changing.');
    }
    expectedSize = result.size;
    const binary = atob(result.base64);
    const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
    if (
      bytes.length > chunkBytes ||
      bytes.length > expectedSize - offset ||
      result.next_offset !== offset + bytes.length
    ) {
      throw new Error('The server returned an invalid file chunk.');
    }
    if (offset < expectedSize && bytes.length === 0) {
      throw new Error('The file changed before the download finished.');
    }
    chunks.push(bytes);
    offset = result.next_offset;
  } while (offset < expectedSize);

  const url = URL.createObjectURL(new Blob(chunks));
  try {
    const link = document.createElement('a');
    link.href = url;
    link.download = name;
    link.click();
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(url), 30_000);
  }
  toast(`Downloading ${name}`);
}

export function downloadTextFile(name, text, type = 'text/plain;charset=utf-8') {
  const url = URL.createObjectURL(new Blob([text], { type }));
  try {
    const link = document.createElement('a');
    link.href = url;
    link.download = name;
    link.click();
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(url), 30_000);
  }
}

export function uploadManagedFiles(root, files) {
  const selected = [...files].map((item) =>
    item.file ? item : { file: item, path: item.webkitRelativePath || item.name },
  );
  if (!selected.length) return;
  // Keep the destination bound to the directory where the user started the upload. The
  // transfer awaits a FileReader and one API call per file; navigating elsewhere mid-transfer
  // must not redirect the remaining files into the newly selected directory.
  const destinationDirectory = state.fileBrowserPath;
  const oversized = selected.find(({ file }) => file.size > 12 * 1024 * 1024);
  if (oversized) {
    toast(`${oversized.file.name} exceeds the current 12 MiB upload limit.`);
    return;
  }
  const upload = async () => {
    for (let index = 0; index < selected.length; index += 1) {
      const { file, path: relative } = selected[index];
      const path = filePath(destinationDirectory, relative);
      const encoded = await new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onerror = () => reject(reader.error || new Error('Could not read upload.'));
        reader.onload = () => resolve(String(reader.result).split(',')[1]);
        reader.readAsDataURL(file);
      });
      await fileOperation('write_binary', { path, base64: encoded });
      toast(`Uploading ${index + 1}/${selected.length}: ${relative}`);
    }
    toast(`${selected.length} file${selected.length === 1 ? '' : 's'} uploaded`);
    await renderFileBrowser(root);
  };
  upload().catch((error) => toast(errorMessage(error, 'Upload failed.')));
}

export async function droppedManagedFiles(dataTransfer) {
  const output = [];
  const walk = async (entry, prefix = '') => {
    if (entry.isFile) {
      const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
      output.push({ file, path: `${prefix}${file.name}` });
      return;
    }
    if (!entry.isDirectory) return;
    const reader = entry.createReader();
    const children = [];
    let batch;
    do {
      batch = await new Promise((resolve, reject) => reader.readEntries(resolve, reject));
      children.push(...batch);
    } while (batch.length);
    await Promise.all(children.map((child) => walk(child, `${prefix}${entry.name}/`)));
  };
  const entries = [...dataTransfer.items].map((item) => item.webkitGetAsEntry?.()).filter(Boolean);
  if (entries.length) await Promise.all(entries.map((entry) => walk(entry)));
  return output.length ? output : [...dataTransfer.files];
}

export async function hostFileOperation(operation, input) {
  const elevation = sessionStorage.getItem(hostAccessTokenKey);
  if (!hostFilesystemElevationActive() || !elevation) {
    throw new Error('Unlock protected host filesystem access first.');
  }
  return json(`/api/v1/plugins/files.host/operations/${operation}`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-homekhelper-host-access-token': elevation,
    },
    body: JSON.stringify(input),
  });
}

export function hostFilesystemElevationRejected(error) {
  if (error?.status !== 403) {
    return /unlock protected host filesystem access first/i.test(error?.message || '');
  }
  return /administrator elevation token required|valid administrator elevation required|administrator elevation belongs to a different session|invalid or expired host filesystem elevation token/i.test(
    error?.message || '',
  );
}
