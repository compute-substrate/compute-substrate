# Laft's lettering

The four typefaces Laft's pages are set in, kept with the site so that no page asks anyone else for them.

| Typeface | Used for | Files |
|---|---|---|
| Inter | reading, on the front | `inter-*` (one file holds every weight) |
| Fraunces | headings, on the front | `fraunces-*` (every weight and optical size) |
| IBM Plex Mono | code everywhere, and 512's own text | `ibm-plex-mono-*` (400, 400 italic, 500, 600) |
| Silkscreen | labels on 512 | `silkscreen-*` |

Each comes as two files: `latin` (what most writing uses) and `latin-ext` (the rarer Latin letters). `fonts.css` says which letters are in which, so a browser fetches only what a page needs.

They are the files of the `@fontsource-variable/inter`, `@fontsource-variable/fraunces`, `@fontsource/ibm-plex-mono` and `@fontsource/silkscreen` packages (5.2.5), unchanged, which carry the faces as Google Fonts serves them. Each is its authors' work, under the SIL Open Font License 1.1 (`OFL.txt`): free to use, bundle and pass on, with the licence kept beside them and not sold on their own.
