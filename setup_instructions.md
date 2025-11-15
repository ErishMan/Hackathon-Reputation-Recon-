# Complete Setup Instructions for VSCode

## ✨ STANDALONE VERSION - No API Keys Required!

This version works completely offline (except for CVE/CISA data fetching which are free public APIs).

> Important: The web app now uses a seed CSV for entity resolution. You must create public/example_data.csv with headers:
> - company_name
> - product_name
> - sha1
> and populate it with your seed data. The app loads this file on startup to seed the resolver.

## 📥 Step 0: Seed Data Setup (required for seed-based identity resolution)

- Create public/example_data.csv at the root of your React app (same place as public/index.html).
- Ensure UTF-8 encoding.
- Example header and row:
  - company_name,product_name,sha1
  - Giorgio Tani,PeaZip,bcd9fd198cab024450c1f2d09d83aeeeee6a2a4a

If you don’t want to seed with this data, you can still run the app; seed data simply enables deterministic, seed-based identity resolution.

## 📥 Step 1: Download All Files

Create a folder structure like this on your computer:

```
reputation-recon/
├── public/
│   └── index.html
├── src/
│   ├── App.js
│   ├── index.js
│   └── index.css
├── package.json
├── requirements.txt
├── reputation_recon.py
├── .gitignore
└── README.md
```

## 📝 Step 2: Copy Files from Artifacts

I've created all the files as artifacts above. Copy each one:

### File 1: `package.json`
Copy from artifact "package.json"

### File 2: `requirements.txt`
Copy from artifact "requirements.txt"

### File 3: `public/index.html`
Copy from artifact "public/index.html"

### File 4: `src/index.js`
Copy from artifact "src/index.js"

### File 5: `src/index.css`
Copy from artifact "src/index.css"

### File 6: `src/App.js`
Copy the ENTIRE React component from the **first artifact** ("Reputation Recon: AI Security Assessor")

### File 7: `reputation_recon.py`
Copy the ENTIRE Python code from the **second artifact** ("Reputation Recon - Python CLI")

### File 8: `.gitignore`
Copy from artifact ".gitignore"

### File 9: `README.md`
Copy from artifact "README.md"

## 🚀 Step 3: Install and Run

### Option A: Web Application

```bash
# Open terminal in VSCode (Ctrl+` or Cmd+`)

# Install dependencies
npm install

# Start development server
npm start

# Browser will open to http://localhost:3000
```

### Option B: Python CLI

```bash
# Create virtual environment
python3 -m venv venv

# Activate (Mac/Linux)
source venv/bin/activate

# Activate (Windows)
venv\Scripts\activate

# Install dependencies (only requests library)
pip install -r requirements.txt

# Run assessment - no API key needed!
python reputation_recon.py "Slack"
```

## 🎯 Quick Test

### Test Web App
1. Open http://localhost:3000
2. Type "Slack" in the search box
3. Click "Assess"
4. Wait ~30 seconds for results

### Test CLI
```bash
python reputation_recon.py "Notion"
python reputation_recon.py "GitHub" --format json
```

## 🔧 VSCode Extensions (Recommended)

Install these for better experience:
- **ES7+ React/Redux/React-Native snippets**
- **Python** by Microsoft
- **Prettier - Code formatter**
- **ESLint**

## 🐛 Common Issues

### Issue: "Module not found"
**Solution:** Run `npm install` again

### Issue: "Python command not found"
**Solution:** Use `python3` instead of `python` on Mac/Linux

### Issue: "requests module not found"
**Solution:** 
```bash
pip install requests
```

### Issue: Port 3000 already in use
**Solution:** Kill existing process or use different port:
```bash
PORT=3001 npm start
```

## 📦 Optional: Create from Scratch

If you prefer, you can create a fresh React app:

```bash
# Create new React app
npx create-react-app reputation-recon
cd reputation-recon

# Install extra dependency
npm install lucide-react

# Then copy src/App.js from the artifact
```

## ✅ Verification Checklist

After setup, verify:
- [ ] `npm start` runs without errors
- [ ] Web app opens in browser
- [ ] Can type in search box
- [ ] `python reputation_recon.py --help` shows help
- [ ] Virtual environment is activated (you see `(venv)` in terminal)
- [ ] **No API key configuration needed!**

## 🎓 Next Steps

1. Test with different products
2. Try both web and CLI versions
3. Review the output format
4. Prepare your demo
5. Read the Quick Reference Card for demo tips

## 💡 Pro Tips

**For Development:**
- Use VSCode's integrated terminal (Ctrl+\`)
- Split terminal to run web + CLI simultaneously
- Use `Ctrl+C` to stop servers

**For Demo:**
- Pre-test all demo products
- Have backup assessments cached
- Test on the actual presentation machine

**For Debugging:**
- Check browser console (F12)
- Check terminal for Python errors
- Use `--format json` to see full data structure

---

## 🆘 Need Help?

If you get stuck:
1. Check the error message carefully
2. Verify all files are in correct locations
3. Make sure dependencies are installed (`npm install` or `pip install -r requirements.txt`)
4. Try restarting VSCode
5. **Remember: No API keys needed for this standalone version!**

**Still stuck?** The web app should work immediately even if CLI has issues. Focus on getting one working first!

Notes:
- The seed CSV is the primary mechanism for deterministic, reproducible identity resolution and snapshot IDs. See readme.md for how to prepare example_data.csv and how the new snapshotting works (seed data + deterministic hashing).

If you’d like, I can also:
- Generate a ready-to-paste example_data.csv cleaned from your pasted data
- Provide a small Node script to pre-convert CSV to SQLite for offline evaluation
- Add a UI toggle for snapshotMode in App.js

Which would you like next?
