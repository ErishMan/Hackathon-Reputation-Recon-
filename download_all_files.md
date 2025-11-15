# 📥 How to Download All Files for VSCode

## Quick Method (Recommended)

### Step 1: Create Project Folder
```bash
mkdir reputation-recon
cd reputation-recon
```

### Step 2: Create Folder Structure
```bash
mkdir public src
```

### Step 3: Download Files

Go through each artifact above and copy the content into these files:

#### Root Directory Files:

1. **package.json** 
   - Artifact: "package.json"
   - Create file: `package.json`

2. **requirements.txt**
   - Artifact: "requirements.txt"
   - Create file: `requirements.txt`

3. **reputation_recon.py**
   - Artifact: "Reputation Recon - Python CLI" (2nd artifact)
   - Create file: `reputation_recon.py`
   - ⚠️ **FULL CODE - scroll through entire artifact**

4. **README.md**
   - Artifact: "README.md"
   - Create file: `README.md`

5. **.gitignore**
   - Artifact: ".gitignore"
   - Create file: `.gitignore`

#### public/ Directory:

6. **public/index.html**
   - Artifact: "public/index.html"
   - Create file: `public/index.html`

#### src/ Directory:

7. **src/App.js** ⭐ **MOST IMPORTANT**
   - Artifact: "Reputation Recon: AI Security Assessor" (1st artifact)
   - Create file: `src/App.js`
   - ⚠️ **FULL CODE - This is the entire React component**

8. **src/index.js**
   - Artifact: "src/index.js"
   - Create file: `src/index.js`

9. **src/index.css**
   - Artifact: "src/index.css"
   - Create file: `src/index.css`

---

## File Checklist

After copying, your structure should look like:

```
reputation-recon/
├── .gitignore                  ✅
├── package.json               ✅
├── requirements.txt           ✅
├── reputation_recon.py        ✅ (FULL Python code)
├── README.md                  ✅
├── public/
│   └── index.html            ✅
└── src/
    ├── App.js                ✅ (FULL React code)
    ├── index.js              ✅
    └── index.css             ✅
```

---

## Copy-Paste Instructions for Each File

### For VSCode:

1. **Open VSCode**
2. **File → Open Folder** → Select `reputation-recon`
3. **Create each file:**
   - Right-click in Explorer → New File
   - Name it according to the list above
   - Copy content from corresponding artifact
   - Paste into VSCode
   - Save (Ctrl+S / Cmd+S)

### ⚠️ Critical Files (Don't Skip!)

**`src/App.js`** - This is the ENTIRE first artifact
- It's about 700 lines of code
- Contains all the React components
- Make sure to copy ALL of it, not just the beginning

**`reputation_recon.py`** - This is the ENTIRE second artifact  
- It's about 600 lines of code
- Contains all the CLI logic
- Make sure to copy ALL of it, not just the beginning

---

## Verify Your Files

Run these commands to check:

```bash
# Check file exists and size
ls -lh src/App.js          # Should be ~30-40KB
ls -lh reputation_recon.py # Should be ~25-35KB

# Count lines
wc -l src/App.js           # Should be ~700 lines
wc -l reputation_recon.py  # Should be ~600 lines
```

On Windows:
```powershell
Get-ChildItem src/App.js
Get-ChildItem reputation_recon.py
```

---

## After Downloading All Files

### 1. Install Dependencies

**For Web App:**
```bash
npm install
```

**For CLI:**
```bash
python3 -m venv venv
source venv/bin/activate  # Mac/Linux
# OR
venv\Scripts\activate     # Windows

pip install -r requirements.txt
```

### 2. Configure API Key

```bash
# Mac/Linux
export ANTHROPIC_API_KEY="sk-ant-your-key-here"

# Windows
set ANTHROPIC_API_KEY=sk-ant-your-key-here
```

### 3. Test Everything

**Web:**
```bash
npm start
# Opens http://localhost:3000
```

**CLI:**
```bash
python reputation_recon.py "Slack"
```

---

## 🎯 Quick Start Checklist

- [ ] Create `reputation-recon` folder
- [ ] Create `public` and `src` subfolders
- [ ] Copy all 9 files from artifacts
- [ ] Verify `src/App.js` is ~700 lines
- [ ] Verify `reputation_recon.py` is ~600 lines
- [ ] Run `npm install`
- [ ] Run `python3 -m venv venv`
- [ ] Run `pip install -r requirements.txt`
- [ ] Set `ANTHROPIC_API_KEY`
- [ ] Test web: `npm start`
- [ ] Test CLI: `python reputation_recon.py "Slack"`

---

## 🆘 Troubleshooting

### "I can't find the artifact"
- Scroll up in the conversation
- Look for artifact titles like "Reputation Recon: AI Security Assessor"
- Click on them to expand

### "The file seems incomplete"
- Make sure to scroll through the ENTIRE artifact
- `src/App.js` and `reputation_recon.py` are large files
- Copy from the very first line to the very last line

### "npm install fails"
- Make sure you have Node.js installed
- Try: `npm install --legacy-peer-deps`
- Or create fresh React app: `npx create-react-app reputation-recon`

### "Python errors"
- Make sure Python 3.8+ is installed
- Make sure virtual environment is activated (you see `(venv)`)
- Try: `pip install --upgrade anthropic requests`

---

## 💡 Alternative: GitHub Download

If copy-pasting is tedious, you can:

1. Create a GitHub repository
2. Push all files there
3. Clone on your machine
4. Follow installation steps

This also helps with version control and collaboration!

---

## ✅ You're Ready!

Once all files are downloaded and dependencies installed:
1. Read `README.md` for overview
2. Read `SETUP_INSTRUCTIONS.md` for detailed setup
3. Check "Quick Reference Card" for demo tips
4. Start building and testing!

**Good luck! 🚀**