@echo off
REM Publish AgentShield to your GitHub account. Run it yourself; it never stores passwords.
cd /d "%~dp0"
where git >nul 2>nul || (echo Install Git first: https://git-scm.com/download/win & pause & exit /b 1)
if exist .venv\Scripts\activate.bat call .venv\Scripts\activate.bat

echo [1/4] Checking that no secret will be published...
python launch.py tools.secret_scan || (echo Fix the files above, then run this again. & pause & exit /b 1)

echo [2/4] Preparing the local repository...
if not exist .github\workflows mkdir .github\workflows
copy /y tools\ci.yml .github\workflows\ci.yml >nul
if not exist .git git init -b main
git config user.name >nul || (set /p GN=Your name for commits: & call git config user.name "%%GN%%")
git config user.email >nul || (set /p GE=Your GitHub e-mail: & call git config user.email "%%GE%%")
git add -A
python launch.py tools.secret_scan || (echo Secret found after staging. Nothing was committed. & pause & exit /b 1)
git commit -m "AgentShield: action firewall for AI agents" || echo Nothing new to commit.

echo [3/4] Creating the GitHub repository...
where gh >nul 2>nul || goto :manual
gh auth status >nul 2>nul || gh auth login
set VIS=private
set /p VIS=Make the repository public or private? [private]: 
gh repo create agentshield --%VIS% --source . --remote origin --push || goto :manual
echo [4/4] Done. CI runs automatically: see the Actions tab of the repository.
pause
exit /b 0

:manual
echo.
echo GitHub CLI not available. Do this once:
echo   1. Create an empty repository named agentshield on https://github.com/new
echo   2. Run:  git remote add origin https://github.com/YOUR_USERNAME/agentshield.git
echo   3. Run:  git push -u origin main
pause
