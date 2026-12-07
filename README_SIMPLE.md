# CSV to Vulnerability Remediations

A standalone script to process Nessus CSV exports and generate an Excel file with only the **Vulnerability Remediations** tab.

## Installation

```bash
pip install -r requirements_simple.txt
```

## Usage

```bash
python csv_to_remediations.py --input-folder ./data --output-file remediations.xlsx
```

### Options

| Option | Short | Description |
|--------|-------|-------------|
| `--input-folder` | `-i` | **Required.** Folder containing Nessus CSV files |
| `--output-file` | `-o` | Output Excel file (default: `Vulnerability_Remediations.xlsx`) |
| `--chunk-size` | | Chunk size for large CSVs (default: 100000) |

## How It Works

1. **Scans** all `.csv` files in the input folder
2. **Extracts patch names** from Plugin ID 66334 (standard Nessus patch plugin)
3. **Fallback**: If no Plugin 66334 data found, uses all unique vulnerability names
4. **Matches** vulnerabilities to patch names across all hosts
5. **Deduplicates** by Host + Port + Vulnerability Name combination
6. **Outputs** Excel file with single "Vulnerability Remediations" sheet

## Output Columns

| Column | Description |
|--------|-------------|
| Host | Target IP/hostname |
| Port | Target port |
| Vulnerability Name | Nessus plugin name |
| Severity | Critical / High / Medium / Low |
| Remediation | Plugin Output text (or "N/A" if not available) |
| Owner | Empty column for tracking assignment |

## Example

```bash
# Process all CSVs in ./nessus_exports folder
python csv_to_remediations.py -i ./nessus_exports -o my_remediations.xlsx

# With custom chunk size for very large files
python csv_to_remediations.py -i ./data -o report.xlsx --chunk-size 50000
```

## Requirements

- Python 3.8+
- pandas
- openpyxl

## Notes

- Processes files in chunks to handle large CSVs (multi-GB) without memory issues
- The "Remediation" column requires the CSV to have a "Plugin Output" column
- If your CSV lacks "Plugin Output", the column will show "N/A"
- Duplicate findings (same host, port, vulnerability) are combined with highest severity