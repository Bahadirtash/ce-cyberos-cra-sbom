# 🦀 CE-CyberOS (`ce-cyberos-cra-sbom`)

[![Bahadirtash/ce-cyberos-cra-sbom MCP server](https://glama.ai/mcp/servers/Bahadirtash/ce-cyberos-cra-sbom/badges/score.svg)](https://glama.ai/mcp/servers/Bahadirtash/ce-cyberos-cra-sbom)

**100% Pure Rust EU Machinery Regulation `(EU) 2023/1230` (effective January 20, 2027) & EU Cyber Resilience Act `(EU) 2024/2847` PLC/HMI Firmware CycloneDX 1.5 SBOM/VEX Generator, Industrial OT Port Auditor & JSON-RPC 2.0 MCP Server.**

Starting **January 20, 2027**, Directive `2006/42/EC` is repealed and replaced by **Regulation (EU) 2023/1230** (Annex III §1.1.9 & §1.2.1 protection against corruption and safety-control cybersecurity), alongside **EU Cyber Resilience Act (CRA)** machine-readable SBOM requirements.

`ce-cyberos-cra-sbom` runs **100% offline** in a single `<1 MB` native Rust binary — zero cloud upload of proprietary PLC ladder, HMI projects, or CNC firmware:

- **Firmware Binary & Project Fingerprinting:** Computes SHA-256 + Shannon entropy (detecting packed/encrypted firmware images) and identifies embedded stacks (`CODESYS`, `Siemens S7`, `Delta DOP`, `Weintek`, `FreeRTOS`, `lwIP`, `U-Boot`, `BusyBox`, `OpenSSL`, `mbedTLS`, `wolfSSL`, `Dropbear`).
- **CycloneDX v1.5 SBOM & VEX Output:** Generates spec-compliant CycloneDX `1.5` Software Bill of Materials and Vulnerability Exploitability eXchange (`VEX`) JSON.
- **Industrial OT Network Surface Check:** Audits `Modbus TCP (502)`, `Siemens S7comm (102)`, `OPC-UA (4840)`, `EtherNet/IP (44818)`, `CODESYS (2455)`, `HMI VNC (5900)`, `FTP (21)`, and `Telnet (23)` against `IEC 62443-3-3` and `EU 2023/1230 Annex III`.
- **MCP Server Mode (`serve`):** Exposes `ce_generate_firmware_sbom` and `ce_scan_ot_ports` to Claude Desktop, Claude Code, Cursor, Windsurf, VS Code, and Antigravity.

---

## Quick Start

### Install from Source
```bash
cargo install --git https://github.com/Bahadirtash/ce-cyberos-cra-sbom
```

### 1. Generate CycloneDX 1.5 SBOM & EU 2023/1230 Audit from CLI
```bash
ce-cyberos-cra-sbom audit \
  --manufacturer "Acme CNC Machinery" \
  --model "DDS-600-P" \
  --serial "SN-2027-001" \
  --stack "Siemens S7-1500 + Weintek HMI + FreeRTOS" \
  --firmware ./firmware.bin \
  --sbom-out ./cyclonedx-sbom.json
```

### 2. Run as an MCP Server
```json
{
  "mcpServers": {
    "ce-cyberos": {
      "command": "ce-cyberos-cra-sbom",
      "args": ["serve"]
    }
  }
}
```

---

## Commercial CE Technical File & Notified-Body Dossier Studio (Zero-SaaS)

The CLI & MCP server are MIT-licensed open source. For machine builders, OEM exporters, and CE certification consultancies needing **printable Annex III Cybersecurity Conformity Certificates, signed Technical File HTML/PDF Dossiers, Remote-Maintenance Key-Switch Declarations, and Multi-Machine Fleet Management** (`100%` browser-local, `$0/month` subscription):

- **[CE-CyberOS (MakineShield) Commercial Technical File Studio](https://omni.bahatechsoftware.com/ce-cyberos-machinery-cra-sbom.html)** — Complete EU 2023/1230 Annex III + CRA Technical Dossier & Certificate Generator.
- **[BahaPass EU — Digital Product Passport (DPP) & GPSR QR Studio](https://omni.bahatechsoftware.com/eu-dpp-gpsr-generator.html)** — Offline EU Battery & Industrial DPP generator.
- **[KasaKalkan — Proforma PDF Tamper Forensics & BEC IBAN Interceptor](https://omni.bahatechsoftware.com/kasakalkan-iban-pdf-forensics.html)** — Zero-cloud wire-fraud protection for industrial exporters.
- **[Omni Services All-14 Compliance & Cybersecurity Catalog](https://omni.bahatechsoftware.com/)** — Built by **BahaTech Software LLC**.

---

## Inspect & Test Online (Glama MCP Directory)

Browse `ce-cyberos-cra-sbom`'s tool schemas and quality score on [Glama MCP Servers](https://glama.ai/mcp/servers/Bahadirtash/ce-cyberos-cra-sbom), or test it online with [MCP Inspector](https://glama.ai/mcp/inspector).

---

## License

MIT © [BahaTech Software LLC](https://omni.bahatechsoftware.com/)

<!-- BAHATECH-ECOSYSTEM-START -->

## Official Packages, Extensions & Pro License

- **crates.io (100% Pure Rust CLI):** `cargo install ce-cyberos-cra-sbom` — [https://crates.io/crates/ce-cyberos-cra-sbom](https://crates.io/crates/ce-cyberos-cra-sbom)
- **Glama.ai MCP Directory:** [https://glama.ai/mcp/servers/@Bahadirtash/ce-cyberos-cra-sbom](https://glama.ai/mcp/servers/@Bahadirtash/ce-cyberos-cra-sbom)
- **Mozilla Firefox Add-on:** [https://addons.mozilla.org/en-US/firefox/addon/ce-cyberos-eu-20231230-cra-sbo/](https://addons.mozilla.org/en-US/firefox/addon/ce-cyberos-eu-20231230-cra-sbo/)
- **Open VSX (Cursor / Windsurf / VSCodium, Verified):** [https://open-vsx.org/extension/bahatech/ce-cyberos-cra-sbom](https://open-vsx.org/extension/bahatech/ce-cyberos-cra-sbom)
- **24/7 x402 v2 / MonetizedMCP Endpoint (Base USDC):** `https://bahatech-revenue-engine-5imrbgsjoq-ew.a.run.app/mcp`
- **Interactive Compliance Guide:** [https://omni.bahatechsoftware.com/guides/eu-cra-cyclonedx-15-sbom-guide-oem.html](https://omni.bahatechsoftware.com/guides/eu-cra-cyclonedx-15-sbom-guide-oem.html)
- **Instant Pro / Master Pass License (Polar.sh — Card / Apple Pay / Google Pay):** [Buy via Polar.sh](https://buy.polar.sh/polar_cl_SQJuCMV0IDyO6q3ks6YjM3p7coN9bGESHDT8e2dN9FO) • [All 15 Suites Storefront](https://omni.bahatechsoftware.com)

<!-- BAHATECH-ECOSYSTEM-END -->
