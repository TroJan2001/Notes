---
title: "ExifTool"
created: 2026-03-11
updated: 2026-12-25
type: tool
tags: [forensics, linux, recon, tool]
---

ExifTool reads, writes and removes metadata in images, documents, audio and video.

## Install

```bash
sudo apt install libimage-exiftool-perl
```

## Read

```bash
exiftool IMAGE.jpg                      # everything
exiftool -a -G1 -s IMAGE.jpg            # duplicates too, with the group and the exact tag name
exiftool -gps:all -c "%.6f" IMAGE.jpg   # GPS only, decimal degrees
exiftool -b -ThumbnailImage IMAGE.jpg > thumb.jpg   # the embedded preview
exiftool -r -csv -Author -Creator -Producer docs/ > meta.csv   # a whole folder
```

What to look for:

- **Images** — camera or phone model, serial number, date and time, GPS position, editing software. The embedded thumbnail can still show what was cropped or blurred later, if the editor didn't renew it
- **Documents** — author names, usernames, company, software versions, internal paths, creation and edit dates

During OSINT, documents downloaded from a target's website often give away the username format and the software in use.

A photo prepared for this note:

```text
[IFD0]          Model                           : Fieldcam 2
[ExifIFD]       SerialNumber                    : AF20-00417
[ExifIFD]       DateTimeOriginal                : 2026:11:14 09:32:10
[ExifIFD]       OffsetTimeOriginal              : +02:00
[IFD0]          Artist                          : t.brandt
[Composite]     GPSPosition                     : 37.9426 N, 23.6470 E
```

The group in brackets matters. `[System]` values such as `FileModifyDate` come from your own disk and only say when you saved the file. `[Composite]` values are calculated by ExifTool from other tags. `DateTimeOriginal` has no time zone of its own, so look for the offset tag before you build a timeline.

## Write and Remove

```bash
exiftool -Artist="Name" IMAGE.jpg
exiftool -all= IMAGE.jpg                       # strip metadata
exiftool -all= -overwrite_original *.jpg       # without keeping backups
```

- ExifTool keeps the old file as `IMAGE.jpg_original` unless you pass `-overwrite_original`. Delete that copy before sharing
- **Office files are read only.** For DOCX, ExifTool 12.76 answers `Writing of DOCX files is not yet supported`. Use the Document Inspector in Office instead
- Metadata is easy to fake, so treat it as a lead, not proof

### PDFs Keep the Old Values

ExifTool never rewrites a PDF. It appends the change, and everything that was there before stays in the file:

![A PDF edited with ExifTool: the original part still holds the old author, the appended part holds the new one. Removing the appended part brings the old author back, a rebuild with qpdf drops it.](../../Attachments/figures/pdf-incremental-update.svg)

```text
$ exiftool -overwrite_original -all:all= report.pdf
Warning: [minor] ExifTool PDF edits are reversible. Deleted tags may be recovered! - report.pdf
$ exiftool -Author report.pdf                # nothing
$ exiftool -pdf-update:all= report.pdf       # undo
$ exiftool -Author report.pdf
Author                          : HARBOUR\t.brandt
```

To drop the old values, rebuild the file with another tool after the edit:

```bash
exiftool -overwrite_original -all:all= in.pdf
qpdf --linearize in.pdf out.pdf
grep -a -c 'HARBOUR' out.pdf      # 0
```

The same trick works the other way round in an investigation: if a published PDF was "cleaned" with ExifTool, the undo command shows what was removed.

## Related Notes

- [[pdfinfo]] — quick look at a PDF
- [[Steganography]] — data hidden in the content itself

## References

- [ExifTool: PDF tags and why edits are reversible](https://exiftool.org/TagNames/PDF.html)
