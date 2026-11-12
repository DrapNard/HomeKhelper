# Office document preview

`office.preview` is an optional file opener for current Office Open XML and OpenDocument packages:

- Writer/Word: `.docx`, `.odt`
- Calc/Excel: `.xlsx`, `.ods`
- Impress/PowerPoint: `.pptx`, `.odp`

It extracts bounded text and table values and returns HomeKhelper's safe component tree. The UI
renders that tree without executing document content. Legacy binary `.doc`, `.xls`, and `.ppt`
remain download-only. Macro-enabled formats are not offered.

Preview work starts only when a user opens a file; the module has no persistent converter process.
The API checks `file.read` on the selected managed path, and the plugin repeats that exact-resource
check before opening the file. Absolute paths, traversal, symbolic links, and non-regular files are
rejected.

The package and preview limits are 16 MiB compressed, 32 MiB total expanded, 256 ZIP entries,
2 MiB per XML part, 48 XML nesting levels, 96 KiB extracted text, 400 text blocks, 100 table rows,
12 columns, 32 presentation slides, and four seconds per worker request. At most two preview
workers run at once; when both are busy, a new preview is rejected for retry rather than queued.
XML document types/entity declarations, external relationships (including URI targets missing an
external-mode marker), and macro or ActiveX payload paths are rejected. Unsupported or invalid
packages fail closed and can still be downloaded as files.
