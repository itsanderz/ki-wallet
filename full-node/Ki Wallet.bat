@echo off
title Ki Wallet
rem Starts Ki Wallet inside WSL (your default Linux); it opens in your browser.
rem Run install.sh in WSL first. Close this window to quit the wallet.
wsl.exe -- sh -lc "$HOME/kindelia-wallet/kiwallet"
pause
