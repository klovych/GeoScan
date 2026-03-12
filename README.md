# GeoScan - Georgia Digital Intelligence

**GeoScan v1.0** - Special OSINT tool to find digital traces in Georgia (.GE domains and local services).

## Features

- **Georgia Focus**: Search on popular Georgian sites and international platforms popular in Georgia
- **English Interface**: All messages and output in English
- **Special Database**: Only Georgia-relevant sites included
- **Country Flag [GE]**: Marks found results with Georgian flag

## Supported Platforms

### International (Popular in Georgia)
- Facebook, Instagram, LinkedIn, Telegram, Twitter, Pinterest
- YouTube, TikTok, Reddit, GitHub, Discord, Snapchat, WhatsApp, Viber

### Georgian Sites (.GE)
- **forum.ge** - Biggest Georgian forum
- **myauto.ge** - Car portal
- **jobs.ge** - Job search
- **gancxadeba.ge** - Classified ads
- **ss.ge** - Real estate
- **ebay.ge** - Online auctions
- **tbi.ge**, **liberty.ge**, **silknet.ge**, **magti.ge** - Banks and telecom
- **georgianjournal.ge**, **civil.ge**, **interpressnews.ge** - News
- **tvpirveli.ge**, **imedi.ge**, **rustavi2.ge**, **palitra.ge** - Media

## Installation

```bash
# Download the project
cd geoscanner

# Install dependencies
pip install -r requirements.txt
```

## How to Use

### Basic Search
```bash
python geoscan.py --target username
```

### Advanced Options
```bash
# Search with detailed output
python geoscan.py --target username --verbose

# Save results to file
python geoscan.py --target username --output results.txt

# Search multiple users
python geoscan.py --target user1 user2 user3

# Use proxy
python geoscan.py --target username --proxy socks5://127.0.0.1:1080

# Search specific sites only
python geoscan.py --target username --site Facebook --site Telegram
```

### Example Output
```
    ╔══════════════════════════════════════════════════════════════╗
    ║                                                              ║
    ║    GEOSCAN v1.0 | Georgia Digital Intelligence              ║
    ║                                                              ║
    ║    Focus: Georgia (.GE) and Caucasus region                ║
    ║                                                              ║
    ╚══════════════════════════════════════════════════════════════╝

[*] Searching for username 'testuser' across Georgian digital networks...
[GE] Facebook: Claimed
[GE] Instagram: Claimed
[GE] forum.ge: Not Found!
[GE] myauto.ge: Not Found!
[GE] Telegram: Claimed
```

## Results

Results are saved in `geoscan_results/` folder:
- `username.txt` - Text file with found links
- `username.csv` - CSV file (with --csv flag)
- `username.xlsx` - Excel file (with --xlsx flag)

## Legal Use

GeoScan is for:
- **OSINT research** for legal purposes
- **Cybersecurity** and threat analysis
- **Journalistic investigations**
- **Online reputation checks**

**Important**: Use the tool responsibly according to Georgian and international laws.

## License

GeoScan is a specialized fork of the Sherlock project.  
Original core by Sherlock Project (MIT).  
Modified and maintained by SplitSec (2026).

## Support

For problems or suggestions to add new Georgian sites, create an issue in the repository.
