@echo off
rem Test double for naabu: runs test\fake_naabu.py (see docs\SPEC.md section 9).
python "%~dp0fake_naabu.py" %*
exit /b %ERRORLEVEL%
