--8<-- "CHANGELOG.md"

## Other Releases

For releases that are not on this page, such as the releases before 0.12.4, see the [GitHub Releases page](https://github.com/HexRaysSA/ida-hcli/releases).

## Upgrade Instructions

### General Upgrade Process

To upgrade HCLI to the latest version:

=== "macOS and Linux"
    ```bash
    curl -LsSf https://hcli.docs.hex-rays.com/install | sh
    ```

=== "Windows"
    ```powershell
    iwr -useb https://hcli.docs.hex-rays.com/install.ps1 | iex
    ```

### Installing a Specific Version

If you need a specific version:

=== "macOS and Linux"
    ```bash
    curl -LsSf https://hcli.docs.hex-rays.com/install | sh -s -- --version 0.12.6
    ```

=== "Windows"
    ```powershell
    iwr https://hcli.docs.hex-rays.com/install.ps1 -OutFile install.ps1
    .\install.ps1 -Version "0.12.6"
    ```

### Breaking Changes

Breaking changes are rare in 0.x versions but will be clearly marked here when they occur. Major version 1.0.0 and beyond will follow strict semantic versioning.

!!! warning "Pre-1.0 Versioning"

    HCLI is currently in 0.x versions. While we aim for stability, breaking changes may occur between minor versions (0.x.0 releases) before reaching 1.0.0.
