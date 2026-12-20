# REXOR-RE2 – Reverse Engineering Exercise

Short write-up of the **REXOR-RE2** exercise: a ransomware-like ELF sample (`rexor`) is analysed with Ghidra on REMnux, and the encrypted file `flag.txt.REXOR` is decrypted.

📄 Full details with all screenshots: **[REPORT.md](REPORT.md)**

---

## ⚠️ Sample Download – Read the Warnings First

Sample link (as given in the original exercise write-up):

<https://ln5.sync.com/dl/4e8cbabc0/view/default/25194813300000?sync_id=0#rvmwj72j-u5azffk9-8a8j9i3m-5tehccr3>

> **WARNING – this is a malware-style training sample.**
>
> - The archive contains `rexor`, an ELF program that **encrypts and renames the files in the directory it is run from**. Do **not** run it on your host machine or in a folder that contains files you care about.
> - Open and analyse it **only inside an isolated VM** (the analysis here was done on REMnux). Take a **snapshot** before starting and keep shared folders and network access disabled.
> - If you do execute it, do so in an **empty working directory** that contains only copies of the exercise files.
> - The link points to a third-party file-sharing site. Download it only if you trust the source, and compare hashes if you have a reference. The BuildID seen on the sample is `26ce0b7ec15f258d3878a368b7a15b51226ba4d0`.
> - The sample is provided for **educational use only**.
>
> **Archive password:** `infected`

---

## Overview

| Item | Detail |
|---|---|
| Sample | `rexor` – ELF 64-bit, x86-64, PIE, stripped |
| Archive password | `infected` |
| Target file | `flag.txt.REXOR` |
| Tools | REMnux, Ghidra, CyberChef, Python 3 |
| Algorithm | Single-byte XOR |
| Key | Last two digits of `time(0)` at encryption time |
| Key found | `94` (decimal) = `0x5e` |

## Key Findings

1. `FUN_001015e9` is the real main function (called from `entry` via `__libc_start_main`) → renamed `main`.
2. `main` opens the current directory and, for every regular file, calls an encryption function and then a renaming function.
3. `FUN_00101369` → renamed `tag_file`: appends **`.REXOR`** to the file name and calls `rename()`.
4. `FUN_001014b3`: opens the file in `r+` mode and XORs **every byte** with a key derived from `time(0)`.
5. The key formula is `timestamp - (timestamp / 100) * 100`, i.e. the **last two digits** of the timestamp.
6. The file's **Modify** time (`2024-11-03 17:46:34 UTC`) converts to Unix time `1730655994` (CyberChef) → key **94** → **0x5e**.
7. XORing the file again with `0x5e` restores the original content.

## Analysis Flow

```
main()
 └─ opendir(".")
     └─ for each regular file:
         ├─ FUN_001014b3(file)  → XOR each byte with (time(0) mod 100)
         └─ tag_file(file)      → rename to <file>.REXOR
```

![Main function](images/03-main-function.png)

![Key formula](images/15-key-formula.png)

## Decryptor

```python
decrypted = bytearray()

with open('flag.txt.REXOR', 'rb') as f:
    data = f.read()

for byte in data:
    decrypted.append(byte ^ 0x5e)

with open('decrypted', 'wb') as f:
    f.write(decrypted)
```

## Result

<details>
<summary>Spoiler – click to reveal the flag</summary>

```
Flag: REXOR-RE2-XORNOW
```

![Flag](images/19-flag.png)

</details>

## Repository Contents

```
.
├── README.md      # this summary
├── REPORT.md      # detailed report
└── images/        # screenshots used in the report
```
