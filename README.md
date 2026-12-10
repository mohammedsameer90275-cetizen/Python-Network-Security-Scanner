# Python Network Security Scanner

A beginner-friendly TCP connect port scanner using only Python's standard library.

## Requirements
- Windows 10/11, Linux, or macOS
- Python 3.10+
- On Windows, the Python Launcher (`py`) should be available

## Windows quick start
1. Extract this ZIP into a normal folder.
2. Double-click `run_scanner.bat`.
3. Enter `127.0.0.1` to scan your own computer.
4. The tool prints open ports and saves JSON and CSV reports in this folder.

## Command Prompt examples
Default common ports:
```cmd
py -3 scanner.py 127.0.0.1
```

Selected ports:
```cmd
py -3 scanner.py 127.0.0.1 --ports 22,80,443,8080
```

A small port range:
```cmd
py -3 scanner.py 192.168.1.10 --ports 1-100
```

## Output
- `scan_*.json`: detailed machine-readable report
- `scan_*.csv`: spreadsheet-friendly report

## Limitations
- TCP connect scan only; it does not identify vulnerabilities.
- A failed connection is reported as `closed|filtered`; this tool cannot distinguish those states.
- IPv4 only.
- It accepts localhost and private IPv4 targets only.

## Responsible use
Only scan systems and networks you own or have explicit permission to assess. This is a learning project, not a professional security audit tool.

## Resume wording (after you test it)
**Python Network Security Scanner** — Built a Python TCP connect scanner to check selected ports on authorized localhost/private IPv4 systems and export scan results to JSON and CSV reports.
