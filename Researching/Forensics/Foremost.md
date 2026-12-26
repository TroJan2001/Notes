---
title: "Foremost"
created: 2026-03-11
updated: 2026-12-25
type: tool
tags: [enumeration, linux, recon, tool]
---

Foremost recovers files from a disk image, a storage device or any other file that contains them. It ignores the filesystem and identifies each file by its content, that is, by the byte sequences typical of its format. This technique is called **file carving**. It works even when the filesystem is damaged or the directory entry was deleted.

## How Carving Works

Many formats start and end with fixed bytes. A JPEG starts with `ff d8 ff` and ends with `ff d9`, a PNG starts with `89 50 4e 47` and ends with an `IEND` block, a PDF runs from `%PDF-` to `%%EOF`. Deleting a file usually removes only its entry in the filesystem, so those bytes stay on the disk until something overwrites them. In a test on an ext4 image, `rm` made the picture disappear from the listing and Foremost still returned it with the same checksum.

![A JPEG that lies in one piece: Foremost copies it from header to footer, identical to the original.](../../Attachments/figures/file-carving-one-piece.svg)

![The same JPEG stored in two pieces: the 20 sectors between them are copied too, and the picture is damaged.](../../Attachments/figures/file-carving-two-pieces.svg)

## Useful Commands

```bash
foremost -i FILE                               # carve everything it knows
foremost -t doc,jpg,pdf,xls -i image.dd        # only these types
foremost -t png -i FILE -o recovered           # choose the output directory
```

| Flag | Purpose |
| --- | --- |
| `-i` | Input file |
| `-t` | File types to look for |
| `-o` | Output directory, `output` by default. It must be empty or not exist |
| `-T` | Puts the time in the output directory's name, so a second run doesn't collide with the first |
| `-a` | Skips the error checks and writes every header it finds. For damaged files |
| `-w` | Only writes the list of finds to `audit.txt` |
| `-c` | Uses your own configuration file |
| `-v` | Verbose |

Each type goes into its own folder, and `audit.txt` lists the offset and size of every file found:

```text
$ foremost -i card.img -o out
$ cat out/audit.txt
Num	 Name (bs=512)	       Size	 File Offset	 Comment
0:	00000040.jpg 	      38 KB 	      20480
1:	00000468.jpg 	      48 KB 	     239616
2:	00000459.zip 	       4 KB 	     235008
3:	00000159.png 	     149 KB 	      81408 	  (320 x 240)
4:	00000147.pdf 	       1 KB 	      75264
```

The number in the name is the 512-byte sector: 20480 / 512 = 40. Use it to return to that position in the image and examine the surrounding data.

## Your Own File Types

Built in are common picture, video, archive, PDF and old Office formats. Anything else with a fixed start can be added in a configuration file: extension, case sensitive or not, maximum size, header, optional footer.

```text
key	y	5000	KEYBLOB1	KEYEND!
```

```bash
foremost -c my.conf -i memory.bin -o out
```

## Limits

- Files come back without their original names, dates or paths
- **Fragmented files are damaged.** Carving copies one continuous range, so foreign data in the middle ends up inside the file. Open each find before you trust it
- **SSDs lose deleted data soon.** Many systems run `fstrim` about once a week, which tells the drive to discard every block the filesystem no longer uses
- Encrypted disks only show random data unless you carve the unlocked volume
- If the filesystem is still intact, recover through it first (The Sleuth Kit, `extundelete`), because that keeps names and dates
- Work on a copy of the evidence, never on the original disk, and write the output to another disk

For data appended to an image file or embedded in firmware, `binwalk FILE` gives a quicker overview, although it also reports many false positives.

## Related Notes

- [[Steganography]]
- [[ExifTool]] — metadata in the recovered files

## References

- [Debian manpages: foremost(8)](https://manpages.debian.org/bookworm/foremost/foremost.8.en.html)
- [man7.org: fstrim(8)](https://man7.org/linux/man-pages/man8/fstrim.8.html)
