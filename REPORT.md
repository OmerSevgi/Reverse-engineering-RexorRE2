# REXOR-RE2 – Reverse Engineering Report

> Static analysis of a ransomware-like ELF sample (`rexor`) with Ghidra on REMnux, followed by recovery of the encrypted `flag.txt.REXOR` file.

---

## 1. Summary

| Item | Finding |
|---|---|
| Sample | `rexor` (ELF 64-bit LSB PIE, x86-64, dynamically linked, stripped) |
| Encrypted file | `flag.txt.REXOR` |
| Tools | REMnux, Ghidra, CyberChef, Python 3 |
| Encryption | Byte-by-byte XOR |
| Key source | Current time (`time(0)`), reduced to its last two decimal digits |
| Key for this sample | `94` decimal = `0x5e` |
| Renaming behaviour | Appends the `.REXOR` extension to the file name |
| Result | `Flag: REXOR-RE2-XORNOW` |

The key is not hard-coded. It is derived from the timestamp of the moment of encryption, so the key was recovered from the file's **Modify** time.

---

## 2. Environment and Sample Acquisition

The sample was downloaded from the link given in the original write-up (see the warnings in `README.md`). It arrives as a password-protected ZIP archive; the password is `infected`.

When the archive was extracted on REMnux, two files appeared: `flag.txt.REXOR` and `rexor`.

![Unzip and file output](images/01-unzip-file-info.png)

Output of the `file` command:

- `rexor`: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, **stripped** (BuildID[sha1] `26ce0b7ec15f258d3878a368b7a15b51226ba4d0`).
- `flag.txt.REXOR`: `data` – i.e. no recognizable file format, which is consistent with encrypted content.

Because the binary is stripped, Ghidra shows auto-generated names (`FUN_...`) instead of function names. Part of the work was therefore to understand each function and rename it.

---

## 3. Static Analysis with Ghidra

### 3.1 Entry point and `main`

Ghidra found the `entry` function. It passes `FUN_001015e9` as the first argument of `__libc_start_main`, which is the position of the program's main function.

![entry function](images/02-entry-function.png)

`FUN_001015e9` was therefore renamed to **`main`**.

![main function](images/03-main-function.png)

The decompiled `main` shows the overall behaviour:

1. It opens the current directory with `opendir(".")` and prints `Unable to open directory` if that fails.
2. It reads directory entries in a loop with `readdir`.
3. For each entry whose `d_type` is the regular-file type, it prints the file name with `puts`.
4. For each such entry it calls two functions in this order:
   - first `FUN_001014b3(d_name)`,
   - then `FUN_00101369(d_name)`.

The two called functions are analysed below.

### 3.2 `FUN_00101369` – the file renaming function

The decompiled function contains the string `".REXOR"`, builds a new file name from the original one, and finishes with a call to `rename(...)`.

![FUN_00101369 decompiled](images/04-FUN_00101369-decompile.png)

In short, it:

- takes the original file name (`param_1`),
- copies it into a new buffer with `strcpy`,
- appends `.REXOR` with `strcat`,
- calls `rename(old_name, new_name)`.

![rename call](images/05-rename-call.png)

#### Variable renaming

To make the function readable, the variables were renamed as follows.

| Original | New name | Reason |
|---|---|---|
| `param_1` | `filename` | It is the original file name |
| `local_70` | `local_filename` | It holds the original file name |
| `sVar4` / `sVar2` | `length_of_filename` | Result of `strlen` on the file name |
| `local_50` | `new_file_length` | `length_of_filename + 5`, the length of the new name |

Before renaming:

![function signature](images/06-FUN_00101369-signature.png)

After renaming `param_1` and `local_70`:

![local_filename](images/07-local-filename.png)

The length of the file name:

![strlen](images/08-strlen-filename.png)

Adding 5 to get the new file name length:

![new length + 5](images/09-new-length-plus-5.png)

Because this function changes a file's name, it was renamed **`tag_file`**. Back in `main` the call now reads clearly:

![tag_file in main](images/10-tag_file-renamed.png)

### 3.3 `FUN_001014b3` – the encryption function

The second function opens the file and modifies its content.

![FUN_001014b3 decompiled](images/11-FUN_001014b3-decompile.png)

Observed behaviour in the decompiled code:

- The file is opened with `fopen(param_1, "r+")` (read and write). If it cannot be opened, the program prints `Could not open file.`
- `time(0)` is stored in a variable (`tVar2`).
- A key value is computed from that timestamp (see 3.4) and printed with `printf("%d", ...)`.
- A `while(true)` loop then processes the file one byte at a time:
  1. `fgetc` reads one byte,
  2. the loop stops when the value equals `0xffffffff` (end of file),
  3. `ftell` stores the current position,
  4. `fseek(..., offset - 1, 0)` moves back one byte,
  5. `fputc(byte ^ key, stream)` writes the XORed byte over the original,
  6. `fseek` returns to the stored position.
- The file is closed with `fclose`.

So every byte of the file is **XORed with a single key byte** and written back in place.

Variable renaming in this function:

| Original | New name | Reason |
|---|---|---|
| `param_1` | `filename` | It is the name of the file being opened by `fopen` |
| `tVar2` | `timestamp` | It holds the return value of `time(0)` |
| `uVar3` / `uVar2` | `key` | The second operand of the XOR |

The call that stores the current time, and the variable that was renamed **`timestamp`**:

![time call](images/12-time-call.png)

![timestamp variable](images/13-timestamp-variable.png)

The XOR operation – one operand is the file byte (`uVar1`), the other (`uVar2`) is the key, so the second was renamed **`key`**:

![fputc XOR](images/14-xor-fputc.png)

### 3.4 How the key is calculated

After renaming, the key line is:

```c
key = (int)timestamp + (int)(timestamp / 100) * -100;
```

![key formula](images/15-key-formula.png)

This is `timestamp - (timestamp / 100) * 100`, i.e. the **last two decimal digits** of the timestamp. The key is therefore a number between 0 and 99.

### 3.5 Program flow

```
main()
 └─ opendir(".")
     └─ for each regular file:
         ├─ FUN_001014b3(file)   → XOR every byte with key (last 2 digits of time(0))
         └─ tag_file(file)       → rename to <file>.REXOR
```

---

## 4. Finding the Encryption Time and the Key

To decrypt the file we need the key, and the key depends on **when the file was encrypted**.

The `stat` command on the encrypted file shows its Modify time:

```
Modify: 2024-11-03 17:46:34 +0000
```

![stat output](images/16-stat-modify-time.png)

The Modify time was converted to a Unix timestamp with CyberChef:

```
1730655994  (Sun 3 November 2024 17:46:34 UTC)
```

![CyberChef](images/17-cyberchef-epoch.png)

Applying the key rule found in the code:

- Last two digits of `1730655994` → **94**
- 94 decimal → **0x5e** in hex

---

## 5. Decryption

Because XOR is symmetric, applying the same key a second time restores the original bytes. A short Python script was written:

```python
decrypted = bytearray()

with open('flag.txt.REXOR', 'rb') as f:
    data = f.read()

for byte in data:
    decrypted.append(byte ^ 0x5e)

with open('decrypted', 'wb') as f:
    f.write(decrypted)
```

![decryptor script](images/18-decryptor-script.png)

---

## 6. Result

Running the script and reading the output file:

```
$ python3 decryptor.py
$ cat decrypted
Flag: REXOR-RE2-XORNOW
```

![flag](images/19-flag.png)

**Flag: `REXOR-RE2-XORNOW`**

---

## 7. Conclusions

- `rexor` encrypts every regular file in its working directory by XORing each byte with a **single-byte key**, then renames the file by appending `.REXOR`.
- The key is the **last two digits of the Unix time** at execution, so it is only ever a value from 0 to 99.
- The encryption time can be recovered from the file's **Modify** time, which gives the key directly (`94` → `0x5e` for this sample).
- A symmetric XOR with the same key decrypts the file.

## 8. Tools Used

| Tool | Purpose |
|---|---|
| REMnux | Isolated analysis VM |
| `unzip`, `file`, `stat` | Extraction, file identification, timestamp |
| Ghidra | Decompilation and function renaming |
| CyberChef | Unix timestamp ↔ date conversion |
| Python 3 | Decryptor script |
