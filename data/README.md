# Dataset: NSL-KDD

This folder must contain two files (not uploaded to GitHub because they are large):

| File | Records | Use |
|---|---|---|
| `KDDTrain+.txt` | 125,973 | Training (Random Forest) and rule calibration |
| `KDDTest+.txt`  |  22,544 | Testing only (never used for training) |

Both files have **no header row**: 41 features, then the label, then a difficulty score.
The code in `src/preprocessing.py` adds the official column names.

## Where to get them

Official description: https://www.unb.ca/cic/datasets/nsl.html

Direct download (PowerShell, run inside the project folder):

```powershell
curl.exe -L -o data/KDDTrain+.txt "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTrain%2B.txt"
curl.exe -L -o data/KDDTest+.txt  "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTest%2B.txt"
```

Check the line counts: `KDDTrain+.txt` has 125,973 lines and `KDDTest+.txt` has 22,544 lines.
