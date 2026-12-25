---
title: "pdfinfo"
created: 2026-03-11
updated: 2026-12-25
type: tool
tags: [forensics, linux, recon, tool]
---

`pdfinfo` prints the metadata of a PDF: title, subject, author, creator (the program that wrote the document), producer (the program that made the PDF), dates, page count, PDF version and whether it is encrypted. It is part of Poppler and only reads: it never changes the file.

## Install

```bash
sudo apt install poppler-utils
```

## Usage

```bash
pdfinfo file.pdf
pdfinfo -custom file.pdf    # also fields the author's software added, such as a department
pdfinfo -meta file.pdf      # XMP metadata, which can differ from the basic fields
pdfinfo -js file.pdf        # JavaScript in the file, worth a look on a suspicious PDF
pdfinfo -url file.pdf       # links
pdfinfo -isodates file.pdf  # dates as 2026-12-24T09:12:00Z, easy to sort
pdfinfo -upw 'password' file.pdf
```

## Read the Output

A test file, trimmed to the lines that matter:

```text
Title:           Q3 depot review
Subject:         Internal draft
Author:          HARBOUR\t.brandt
Creator:         Writer 7.6
CreationDate:    Fri Dec 25 00:00:02 2026 UTC
JavaScript:      no
Pages:           2
Encrypted:       no
PDF version:     1.3
```

| Line | What it gives you |
|------|-------------------|
| `Author` | A Windows domain and login name (`HARBOUR\t.brandt`), so also the format of every other login |
| `Subject` | A public file that calls itself an internal draft |
| `Creator`, `Producer` | Software and version on the author's machine |
| `CreationDate` and `ModDate` | Differ when somebody edited the file after export |
| `JavaScript: yes` | Unusual in a report or invoice. Read it with `-js` before you open the file |

`-url` finds links that exist as PDF objects. An address that is only printed as text on the page doesn't count, so run `pdftotext file.pdf -` and search that too.

### Encrypted Files

`Incorrect password` means the file needs a **user** password to open. If it opens but the line reads `Encrypted: yes (print:no copy:yes change:no ...)`, only an **owner** password is set. The content is then readable by anyone, and the restrictions depend on the reader program respecting them. They are not a protection for confidential text.

## A Whole Folder

```bash
for f in docs/*.pdf; do printf '%s\t%s\n' "$f" "$(pdfinfo "$f" 2>/dev/null | grep -E '^(Author|Creator):' | tr -s ' ' | paste -sd ' ')"; done
```

For more than a few files, `exiftool -r -csv` is more convenient (see [[ExifTool]]).

`pdftotext`, `pdfimages` and `pdfdetach` (embedded files, listed with `pdfdetach -list file.pdf`) come in the same package.

## Defence

Clean files before publishing: export without document properties, or rebuild the PDF. Check the result with `pdfinfo` and `exiftool`, because a normal edit can leave the old values inside (see [[ExifTool]]).

## Related Notes

- [[ExifTool]] — more tags, and it can edit them
- [[Google Hacking, Dorking]] — finding a target's PDFs

## References

- [Debian manpages: pdfinfo(1)](https://manpages.debian.org/trixie/poppler-utils/pdfinfo.1.en.html)
- [Poppler project](https://poppler.freedesktop.org/)
