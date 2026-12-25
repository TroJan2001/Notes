---
title: "Steganography"
created: 2026-03-11
updated: 2026-12-24
type: technique
tags: [enumeration, linux, recon, technique]
---

Steganography hides a file or message inside another file, such as an image or audio file. In CTFs it's a common place for a flag.

## Look Before You Extract

Most "hidden" data needs no special tool:

```bash
file image.jpg                  # is it really what the extension says?
exiftool image.jpg              # metadata and comments
strings -n 8 image.jpg | less   # readable text
binwalk image.jpg               # other files appended or embedded
```

If a file is only appended or embedded, carve it out with [[Foremost]].

## steghide

Hides data in **JPEG, BMP, WAV and AU** files, encrypted with a passphrase. It doesn't support PNG.

```bash
steghide info FILE                  # shows capacity, and embedded data if the passphrase is right
steghide extract -sf FILE           # asks for the passphrase, try an empty one first
steghide embed -cf COVER -ef SECRET # hide a file
```

`steghide info` can't prove that a file is clean. With a wrong passphrase it only says that it couldn't extract anything.

## Cracking the Passphrase

```bash
stegseek FILE WORDLIST              # try a wordlist
stegseek --seed FILE                # detect steghide data without a wordlist
```

```text
$ stegseek dock.jpg words.txt out.txt
[i] Found passphrase: "marigold7"
[i] Original filename: "sec.txt".
[i] Extracting to "out.txt".
```

`--seed` tries every embedding pattern. It tells you whether steghide was used, how much data there is and which cipher. If the data wasn't encrypted, it recovers it with no passphrase.

StegCracker, used in older write-ups, is retired. Its author points to stegseek.

## Least Significant Bit

The classic method for PNG and BMP: replace the lowest bit of each color value with one bit of the message. No value changes by more than 1, so the picture looks the same.

![The bits of the letter K replace the lowest bits of eight color values. Four of them change by 1.](../../Attachments/figures/lsb-steganography.svg)

Eight color values carry one byte, so a 1000 x 1000 RGB picture has room for about 375 KB. `zsteg` tries the common bit orders. It fails when the data was encrypted first, because then the lowest bits only look like noise. A picture with suspiciously even noise in its lowest bit plane is the hint, which `stegsolve` makes visible.

## Other Formats

| Tool | For |
| --- | --- |
| `zsteg` | Hidden data in PNG and BMP |
| `stegsolve` | Applies colour filters to an image to make hidden content visible |
| Sonic Visualiser | Audio: shapes and messages hidden in the spectrogram |

[0xRick's steganography list](https://0xrick.github.io/lists/stego/) covers many more.

## Related Notes

- [[Foremost]]
- [[Custom Wordlists]]

## References

- [RickdeJager/stegseek: README](https://github.com/RickdeJager/stegseek)
- [Paradoxis/StegCracker: retirement notice](https://github.com/Paradoxis/StegCracker)
- Based on: TryHackMe, [*Introductory Researching*](https://tryhackme.com/room/introtoresearch)
