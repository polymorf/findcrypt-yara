# findcrypt-yara
IDA pro plugin to find crypto constants (and more)

![bot](https://github.com/polymorf/findcrypt-yara/raw/master/screen.png)

## Installation Notes
If [yara-x](https://virustotal.github.io/yara-x/) is not already installed on your system, install the `yara-x` package with `pip`.

## User-defined rules

Custom rule files can be stored in :
 - `$HOME/.idapro/plugins/findcrypt-yara/*.yar` under Linux and MacOS.
- `%APPDATA%\\Roaming\\Hex-Rays\\IDA Pro\\plugin\\findcrypt-yara\\*.yar` under Windows.
