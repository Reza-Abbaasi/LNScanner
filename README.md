# LNScanner

![Python](https://img.shields.io/badge/Python-3.13-blue)
![Platform](https://img.shields.io/badge/Platform-Windows-lightgrey)
![License](https://img.shields.io/badge/License-MIT-green)
![Purpose](https://img.shields.io/badge/Purpose-Educational-orange)
![Network+](https://img.shields.io/badge/Network%2B-Learning-blueviolet)

A lightweight LAN scanner written in Python for learning and
practicing networking fundamentals.

This project was built as part of my Network+ learning journey
to better understand how local network discovery, device
identification and common network service detection work in
practice.

## Features

- Automatic local network detection
- Multi-threaded host discovery
- MAC address detection
- Vendor lookup (OUI database)
- Basic device type guessing
- Common TCP port scanning
- Colored command-line interface

## Screenshot

![LNScanner Output](screenshots/demo-output.png)

## Requirements

- Python 3.13+
- Windows

## Installation

Clone the repository:

```bash
git clone https://github.com/Reza-Abbaasi/LNScanner.git
```

Go to the project directory:

```bash
cd LNScanner
```

Create a virtual environment (recommended):

```bash
python -m venv .venv
```

Activate the virtual environment:

Windows:

```bash
.venv\Scripts\activate
```

Install the required packages:

```bash
pip install -r requirements.txt
```

Run the program:

```bash
python LNScanner.py
```

## Usage

After launching the program:

1. Select **Start Scan**.
2. Wait for the network scan to complete.
3. Review the discovered devices and detected services.

The scanner automatically detects the local subnet and
performs host discovery before scanning common TCP service ports.

## Project Structure

```text
LNScanner/
├── LNScanner.py
├── oui.txt
├── requirements.txt
├── README.md
├── LICENSE
├── screenshots/
│   └── demo-output.png
└── tools/
    └── demo_screenshot.py
```


## Why I Built This Project

I created LNScanner as a hands-on learning project while studying Network+ and Python.

Instead of only reading about networking concepts,
I wanted to understand them by implementing them myself.

The goal of this project is educational rather than
replacing professional tools like Nmap.

## Limitations

LNScanner is an educational project.

It scans a predefined set of common TCP ports and performs
basic device identification. It is **not intended** to replace
professional security tools such as Nmap.

## Disclaimer

This tool is intended for educational purposes only.

Use it only on networks that you own or have explicit permission to test.

## License

This project is licensed under the MIT License.

## Author

**Reza Abbaasi**

Math Teacher • Network+ Student • Python Learner • Cybersecurity Enthusiast