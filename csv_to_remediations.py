#!/usr/bin/env python3
"""
Simplified Nessus CSV processor - extracts Vulnerability Remediations only.

Usage:
    python csv_to_remediations.py --input-folder ./data --output-file remediations.xlsx

This script:
1. Reads all CSV files from the input folder
2. Extracts patch names from Plugin ID 66334
3. Matches vulnerabilities to patch names
4. Creates an Excel file with only the "Vulnerability Remediations" tab
"""

import argparse
import re
import sys
from pathlib import Path
from collections import defaultdict

import pandas as pd


SEVERITY_MAP = {
    'Critical': 10, 'High': 5, 'Medium': 2, 'Low': 1, 'Info': 0
}
SEV_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}


def normalize_severity(val):
    if not val:
        return "Info"
    s = str(val).strip().lower()
    if s in ("critical", "crit"):
        return "Critical"
    if s in ("high",):
        return "High"
    if s in ("medium", "med"):
        return "Medium"
    if s in ("low",):
        return "Low"
    return "Info"


def process_chunk(chunk):
    """Process a chunk: normalize severity columns."""
    if "Risk" in chunk.columns:
        chunk["Severity"] = chunk["Risk"].apply(normalize_severity)
    elif "Severity" in chunk.columns:
        chunk["Severity"] = chunk["Severity"].apply(normalize_severity)
    else:
        chunk["Severity"] = "Info"
    return chunk


def iter_chunks(file_path, chunk_size=100000):
    """Read CSV in chunks."""
    reader = pd.read_csv(
        file_path, chunksize=chunk_size, dtype=str,
        keep_default_na=False, low_memory=False,
        encoding_errors='replace'
    )
    for chunk in reader:
        yield process_chunk(chunk)


def extract_patch_names(file_path):
    """Extract patch names from Plugin ID 66334."""
    patch_names = set()
    has_plugin_output = False
    for chunk in iter_chunks(file_path):
        if "Plugin Output" in chunk.columns:
            has_plugin_output = True
        patch_rows = chunk[chunk["Plugin ID"].astype(str) == "66334"]
        for _, row in patch_rows.iterrows():
            plugin_output = str(row.get("Plugin Output", ""))
            for patch in re.findall(r"\[([^\[\]]+)\]", plugin_output):
                patch_names.add(re.sub(r"\(\d+\)", "", patch).strip())
    if not has_plugin_output:
        print("  Note: No 'Plugin Output' column found in CSV")
    if not patch_names:
        print("  Note: No Plugin ID 66334 found (no patch names extracted)")
    return patch_names


def build_remediation_data(file_paths, patch_names):
    """Build remediation data from all CSV files."""
    remediation = {}
    
    for file_path in file_paths:
        for chunk in iter_chunks(file_path):
            actionable = chunk[chunk["Severity"] != "Info"]
            
            if not actionable.empty and patch_names:
                name_stripped = actionable["Name"].str.strip()
                patch_mask = name_stripped.isin(patch_names)
                rem_candidates = actionable[patch_mask]
                
                # Check if Plugin Output column exists
                has_plugin_output = "Plugin Output" in rem_candidates.columns
                
                cols = ["Host", "Port", "Name", "Severity"]
                if has_plugin_output:
                    cols.append("Plugin Output")
                
                for row in rem_candidates[cols].itertuples(index=False, name=None):
                    host = row[0]
                    port_val = row[1]
                    name = row[2]
                    sev = row[3]
                    plugin_output = row[4] if has_plugin_output else None
                    
                    port_str = str(port_val) if pd.notna(port_val) and str(port_val).strip() else ""
                    key = (host, port_str, name.strip())
                    # Use plugin_output if available, otherwise use a default message
                    rem_output = str(plugin_output) if has_plugin_output and pd.notna(plugin_output) else "N/A"
                    
                    if key not in remediation:
                        remediation[key] = {
                            "Severity": sev,
                            "Outputs": {rem_output.strip(): rem_output},
                            "Owner": "",
                        }
                    else:
                        existing = remediation[key]
                        existing["Outputs"].setdefault(rem_output.strip(), rem_output)
                        if SEV_ORDER.get(sev, 0) > SEV_ORDER.get(existing["Severity"], 0):
                            existing["Severity"] = sev
    
    return remediation


def write_remediations_excel(remediation, output_path):
    """Write only the Vulnerability Remediations sheet."""
    rem_cols = ["Host", "Port", "Vulnerability Name", "Severity", "Remediation", "Owner"]
    rem_rows = [
        {
            "Host": k[0],
            "Port": k[1],
            "Vulnerability Name": k[2],
            "Severity": v["Severity"],
            "Remediation": "\n---\n".join(v["Outputs"].values()),
            "Owner": v["Owner"],
        }
        for k, v in remediation.items()
    ]
    
    rem_df = pd.DataFrame(rem_rows, columns=rem_cols)
    
    with pd.ExcelWriter(output_path, engine="openpyxl") as writer:
        if not rem_df.empty:
            rem_df.to_excel(writer, sheet_name="Vulnerability Remediations", index=False)
            # Set column widths
            ws = writer.sheets["Vulnerability Remediations"]
            ws.column_dimensions["A"].width = 25  # Host
            ws.column_dimensions["B"].width = 10  # Port
            ws.column_dimensions["C"].width = 50  # Vulnerability Name
            ws.column_dimensions["D"].width = 15  # Severity
            ws.column_dimensions["E"].width = 60  # Remediation
            ws.column_dimensions["F"].width = 15  # Owner
        else:
            pd.DataFrame(columns=rem_cols).to_excel(
                writer, sheet_name="Vulnerability Remediations", index=False
            )
    
    return len(remediation)


def main():
    parser = argparse.ArgumentParser(
        description="Extract Vulnerability Remediations from Nessus CSV files",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python csv_to_remediations.py -i ./data -o remediations.xlsx
  python csv_to_remediations.py --input-folder ./nessus_exports --output-file report.xlsx

The script:
1. Reads all CSV files from the input folder
2. Extracts patch names from Plugin ID 66334 (if present)
3. Falls back to all unique vulnerability names if no patch names found
4. Creates an Excel file with only the "Vulnerability Remediations" tab

Notes:
- The "Remediation" column will be populated from "Plugin Output" if available
- If no "Plugin Output" column exists, it will show "N/A"
- Duplicate host+port+vulnerability combinations are deduplicated
        """
    )
    parser.add_argument(
        "--input-folder", "-i", required=True,
        help="Folder containing Nessus CSV files"
    )
    parser.add_argument(
        "--output-file", "-o", default="Vulnerability_Remediations.xlsx",
        help="Output Excel file path (default: Vulnerability_Remediations.xlsx)"
    )
    parser.add_argument(
        "--chunk-size", type=int, default=100000,
        help="Chunk size for reading large CSVs (default: 100000)"
    )
    
    args = parser.parse_args()
    
    input_folder = Path(args.input_folder)
    if not input_folder.exists():
        print(f"Error: Input folder '{input_folder}' does not exist")
        sys.exit(1)
    
    csv_files = list(input_folder.glob("*.csv"))
    if not csv_files:
        print(f"Error: No CSV files found in '{input_folder}'")
        sys.exit(1)
    
    print(f"Found {len(csv_files)} CSV file(s): {[f.name for f in csv_files]}")
    
    # Step 1: Extract patch names from all files
    print("Extracting patch names from Plugin ID 66334...")
    all_patch_names = set()
    for csv_file in csv_files:
        patch_names = extract_patch_names(csv_file)
        all_patch_names.update(patch_names)
        print(f"  {csv_file.name}: {len(patch_names)} patch names")
    
    print(f"Total unique patch names: {len(all_patch_names)}")
    if all_patch_names:
        print(f"  Examples: {list(all_patch_names)[:5]}")
    
    # Fallback: if no patch names found, use all unique vulnerability names
    if not all_patch_names:
        print("No patch names from Plugin 66334. Using fallback: all vulnerability names...")
        all_patch_names = set()
        for csv_file in csv_files:
            for chunk in iter_chunks(csv_file):
                unique_names = chunk["Name"].dropna().unique()
                all_patch_names.update(unique_names)
        print(f"Fallback patch names: {len(all_patch_names)}")
        if all_patch_names:
            print(f"  Examples: {list(all_patch_names)[:5]}")
    
    # Step 2: Build remediation data
    print("Building remediation data...")
    remediation = build_remediation_data(csv_files, all_patch_names)
    print(f"Found {len(remediation)} unique remediation entries")
    
    # Step 3: Write Excel
    print(f"Writing output to '{args.output_file}'...")
    count = write_remediations_excel(remediation, args.output_file)
    print(f"Done! Created {count} remediation rows in 'Vulnerability Remediations' tab")


if __name__ == "__main__":
    main()