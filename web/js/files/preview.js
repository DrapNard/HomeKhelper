// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { json } from '../core/api.js';
import { ui } from '../core/ui-kit.js';
import { displayBytes, downloadManagedFile, fileOperation } from './core.js';
import { appendOperationResult } from '../plugins/components.js';
import { errorMessage } from '../shell/router.js';

export function parseCsvPreview(source, maxRows = 1000, maxColumns = 100, delimiter = ',') {
  if (
    typeof delimiter !== 'string' ||
    delimiter.length !== 1 ||
    ['"', '\r', '\n'].includes(delimiter)
  ) {
    throw new Error('The spreadsheet delimiter is invalid.');
  }
  const rows = [];
  let row = [];
  let cell = '';
  let quoted = false;
  let truncated = false;
  for (let index = 0; index < source.length; index += 1) {
    const character = source[index];
    if (quoted) {
      if (character === '"' && source[index + 1] === '"') {
        cell += '"';
        index += 1;
      } else if (character === '"') {
        quoted = false;
      } else {
        cell += character;
      }
      continue;
    }
    if (character === '"' && cell.length === 0) {
      quoted = true;
    } else if (character === delimiter) {
      if (row.length >= maxColumns - 1) {
        throw new Error(`CSV preview supports up to ${maxColumns} columns per row.`);
      }
      row.push(cell);
      cell = '';
    } else if (character === '\n' || character === '\r') {
      row.push(cell);
      cell = '';
      if (row.some((value) => value.length > 0)) rows.push(row);
      row = [];
      if (character === '\r' && source[index + 1] === '\n') index += 1;
      if (rows.length >= maxRows) {
        truncated = index + 1 < source.length;
        break;
      }
    } else {
      cell += character;
    }
  }
  if (quoted) throw new Error('This CSV file has an unclosed quoted field.');
  if (!truncated && (cell.length > 0 || row.length > 0)) {
    row.push(cell);
    if (row.some((value) => value.length > 0)) rows.push(row);
  }
  const columnCount = Math.min(maxColumns, Math.max(0, ...rows.map((values) => values.length)));
  return {
    rows: rows.map((values) => [
      ...values.slice(0, columnCount),
      ...Array(Math.max(0, columnCount - values.length)).fill(''),
    ]),
    truncated,
  };
}

export async function readManagedCsvText(path) {
  const maximumBytes = 2 * 1024 * 1024;
  const chunkBytes = 256 * 1024;
  const chunks = [];
  let expectedSize;
  let offset = 0;
  do {
    const result = await fileOperation('read_chunk', { path, offset, limit: chunkBytes });
    if (!Number.isSafeInteger(result.size) || result.size < 0 || result.size > maximumBytes) {
      throw new Error('CSV preview is limited to 2 MiB. Download the file to view it instead.');
    }
    if (expectedSize !== undefined && result.size !== expectedSize) {
      throw new Error('The file changed while loading. Close the preview and retry.');
    }
    expectedSize = result.size;
    const binary = atob(result.base64);
    const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
    if (
      bytes.length > chunkBytes ||
      bytes.length > expectedSize - offset ||
      result.next_offset !== offset + bytes.length
    ) {
      throw new Error('The server returned an invalid CSV preview chunk.');
    }
    if (offset < expectedSize && bytes.length === 0)
      throw new Error('The CSV file changed before loading finished.');
    chunks.push(bytes);
    offset = result.next_offset;
  } while (offset < expectedSize);
  const bytes = new Uint8Array(offset);
  let cursor = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, cursor);
    cursor += chunk.length;
  }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw new Error('This CSV file is not valid UTF-8 text.');
  }
}

export async function renderManagedCsvPreview(editor, path, name, delimiter = ',') {
  editor.replaceChildren();
  editor.showModal();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.id = 'file-editor-title';
  title.textContent = name;
  editor.setAttribute('aria-labelledby', title.id);
  const close = ui.button('Close preview', { variant: 'ghost', onClick: () => editor.close() });
  heading.append(title, close);
  const status = document.createElement('p');
  status.className = 'hint';
  status.setAttribute('role', 'status');
  status.setAttribute('aria-live', 'polite');
  status.textContent = 'Loading a read-only spreadsheet preview…';
  const surface = document.createElement('div');
  surface.className = 'csv-preview';
  editor.append(heading, status, surface);
  try {
    const parsed = parseCsvPreview(await readManagedCsvText(path), 1000, 100, delimiter);
    if (!parsed.rows.length) {
      status.textContent = 'This CSV file has no rows.';
      return;
    }
    const table = document.createElement('table');
    table.className = 'csv-preview-table';
    const caption = document.createElement('caption');
    caption.textContent = `Read-only ${delimiter === '\t' ? 'TSV' : 'CSV'} spreadsheet preview of ${name}`;
    table.append(caption);
    const head = document.createElement('thead');
    const headerRow = document.createElement('tr');
    for (const value of parsed.rows[0]) {
      const cell = document.createElement('th');
      cell.scope = 'col';
      cell.textContent = value;
      headerRow.append(cell);
    }
    head.append(headerRow);
    table.append(head);
    const body = document.createElement('tbody');
    for (const values of parsed.rows.slice(1)) {
      const row = document.createElement('tr');
      for (const value of values) {
        const cell = document.createElement('td');
        cell.textContent = value;
        row.append(cell);
      }
      body.append(row);
    }
    table.append(body);
    surface.replaceChildren(table);
    status.textContent = `${parsed.rows.length} row(s) shown${parsed.truncated ? ' · preview limited to the first 1,000 rows' : ''}. This view is read-only.`;
  } catch (error) {
    status.textContent = errorMessage(error, 'Could not load the CSV preview.');
  }
}

export async function renderManagedOfficePreview(editor, path, name, openerPlugin, opener) {
  editor.replaceChildren();
  editor.showModal();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.id = 'file-editor-title';
  title.textContent = name;
  editor.setAttribute('aria-labelledby', title.id);
  const close = ui.button('Close preview', { variant: 'ghost', onClick: () => editor.close() });
  heading.append(title, close);
  const description = document.createElement('p');
  description.className = 'hint';
  description.textContent = opener.description;
  const output = document.createElement('div');
  output.className = 'file-open-output';
  output.setAttribute('role', 'status');
  output.setAttribute('aria-live', 'polite');
  output.textContent = 'Preparing a safe, read-only preview…';
  editor.append(heading, description, output);
  try {
    const result = await json(
      `/api/v1/plugins/${encodeURIComponent(openerPlugin)}/operations/${encodeURIComponent(opener.operation)}`,
      {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ path }),
      },
    );
    appendOperationResult(output, result, openerPlugin);
    output.setAttribute('role', 'region');
    output.removeAttribute('aria-live');
  } catch (error) {
    output.textContent = errorMessage(error, 'The Office document could not be previewed.');
  }
}

export function renderOfficeDocumentDownload(editor, path, name) {
  editor.replaceChildren();
  editor.showModal();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.id = 'file-editor-title';
  title.textContent = name;
  editor.setAttribute('aria-labelledby', title.id);
  const close = ui.button('Close preview', { variant: 'ghost', onClick: () => editor.close() });
  heading.append(title, close);
  const message = document.createElement('p');
  message.className = 'workspace-intro';
  message.textContent =
    'This Office document format does not have an in-browser preview. Download the file to open it with a trusted office application.';
  const status = document.createElement('p');
  status.className = 'hint';
  status.setAttribute('role', 'status');
  status.setAttribute('aria-live', 'polite');
  const download = ui.button('Download document', { variant: 'primary', icon: 'download' });
  download.onclick = async () => {
    download.disabled = true;
    status.textContent = 'Preparing a bounded download…';
    try {
      await downloadManagedFile(path, name);
      status.textContent = `Download started for ${name}.`;
    } catch (error) {
      status.textContent = errorMessage(error, 'The document could not be downloaded.');
    } finally {
      download.disabled = false;
    }
  };
  editor.append(heading, message, status, download);
}

export function managedMediaDescriptor(name) {
  const extension = name.includes('.') ? name.split('.').pop().toLocaleLowerCase() : '';
  const rasterImages = {
    avif: 'image/avif',
    bmp: 'image/bmp',
    gif: 'image/gif',
    jpeg: 'image/jpeg',
    jpg: 'image/jpeg',
    png: 'image/png',
    webp: 'image/webp',
  };
  const audio = {
    flac: 'audio/flac',
    m4a: 'audio/mp4',
    mp3: 'audio/mpeg',
    oga: 'audio/ogg',
    ogg: 'audio/ogg',
    wav: 'audio/wav',
  };
  const video = {
    m4v: 'video/mp4',
    mov: 'video/quicktime',
    mp4: 'video/mp4',
    ogv: 'video/ogg',
    webm: 'video/webm',
  };
  if (extension === 'pdf') return { kind: 'pdf', mime: 'application/pdf' };
  if (rasterImages[extension]) return { kind: 'image', mime: rasterImages[extension] };
  if (audio[extension]) return { kind: 'audio', mime: audio[extension] };
  if (video[extension]) return { kind: 'video', mime: video[extension] };
  return null;
}

export async function readManagedMediaBlob(path, descriptor) {
  const maximumBytes = 64 * 1024 * 1024;
  const chunkBytes = 1024 * 1024;
  const chunks = [];
  let expectedSize;
  let offset = 0;
  do {
    const result = await fileOperation('read_chunk', { path, offset, limit: chunkBytes });
    if (!Number.isSafeInteger(result.size) || result.size < 0 || result.size > maximumBytes) {
      throw new Error('Preview is limited to 64 MiB. Download the file to open it instead.');
    }
    if (expectedSize !== undefined && result.size !== expectedSize) {
      throw new Error('File size changed while loading the preview. Close it and retry.');
    }
    expectedSize = result.size;
    const binary = atob(result.base64);
    const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
    if (
      bytes.length > chunkBytes ||
      bytes.length > expectedSize - offset ||
      result.next_offset !== offset + bytes.length
    ) {
      throw new Error('The server returned an invalid preview chunk.');
    }
    if (offset < expectedSize && bytes.length === 0) {
      throw new Error('The file changed before the preview finished loading.');
    }
    chunks.push(bytes);
    offset = result.next_offset;
  } while (offset < expectedSize);
  const blob = new Blob(chunks, { type: descriptor.mime });
  if (descriptor.kind === 'pdf') {
    const header = new Uint8Array(await blob.slice(0, 5).arrayBuffer());
    if (header.length !== 5 || String.fromCharCode(...header) !== '%PDF-') {
      throw new Error('This file does not contain a valid PDF header. Download it to inspect it.');
    }
  }
  return blob;
}

export async function renderManagedMediaPreview(editor, path, name, descriptor) {
  editor.replaceChildren();
  editor.showModal();
  const previewToken = {};
  editor.mediaPreviewToken = previewToken;
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = name;
  title.id = 'file-editor-title';
  editor.setAttribute('aria-labelledby', title.id);
  const close = document.createElement('button');
  close.type = 'button';
  close.className = 'link-button';
  close.textContent = 'Close preview';
  let previewUrl;
  const dispose = () => {
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    previewUrl = undefined;
    if (editor.mediaPreviewToken === previewToken) editor.mediaPreviewToken = undefined;
  };
  close.onclick = () => {
    dispose();
    editor.close();
  };
  editor.addEventListener('close', dispose, { once: true });
  heading.append(title, close);
  const status = document.createElement('p');
  status.className = 'hint';
  status.setAttribute('role', 'status');
  status.setAttribute('aria-live', 'polite');
  status.id = 'file-media-preview-status';
  status.textContent = 'Loading a local preview…';
  const surface = document.createElement('div');
  surface.className = `file-media-preview${descriptor.kind === 'pdf' ? ' file-media-preview--document' : ''}`;
  editor.append(heading, status, surface);
  try {
    const blob = await readManagedMediaBlob(path, descriptor);
    if (!editor.open || editor.mediaPreviewToken !== previewToken) return;
    previewUrl = URL.createObjectURL(blob);
    const media = document.createElement(
      descriptor.kind === 'image' ? 'img' : descriptor.kind === 'pdf' ? 'object' : descriptor.kind,
    );
    media.className = 'file-media-preview__content';
    media.controls = descriptor.kind !== 'image';
    media.preload = 'metadata';
    media.setAttribute(
      'aria-label',
      `${descriptor.kind[0].toUpperCase()}${descriptor.kind.slice(1)} preview for ${name}`,
    );
    media.setAttribute('aria-describedby', status.id);
    if (descriptor.kind === 'image') media.alt = name;
    if (descriptor.kind === 'pdf') {
      media.type = descriptor.mime;
      media.data = previewUrl;
      media.title = `${name} PDF preview`;
      const fallback = document.createElement('a');
      fallback.href = previewUrl;
      fallback.download = name;
      fallback.textContent = 'Download PDF';
      media.append(fallback);
    } else {
      media.src = previewUrl;
    }
    media.addEventListener(
      'error',
      () => {
        if (!editor.open || editor.mediaPreviewToken !== previewToken) return;
        status.textContent = `${descriptor.kind[0].toUpperCase()}${descriptor.kind.slice(1)} preview could not be opened. Download the original file instead.`;
        const fallback = document.createElement('a');
        fallback.href = previewUrl;
        fallback.download = name;
        fallback.textContent = 'Download original file';
        surface.append(fallback);
      },
      { once: true },
    );
    surface.replaceChildren(media);
    status.textContent = `${descriptor.kind[0].toUpperCase()}${descriptor.kind.slice(1)} preview · ${displayBytes(blob.size)}`;
  } catch (error) {
    status.textContent = errorMessage(error, 'Could not load this preview.');
  }
}
