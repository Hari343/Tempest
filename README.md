## Tempest

Tempest is a penetration testing tool that automates the process of scanning and exploiting vulnerabilities in a target system. It leverages Nmap for network discovery and Metasploit for exploitation requirements.
Tempest also incorporates a nice GUI built with WPF to make the pentesting process user-friendly and efficient.

Currently Tempest only supports Windows.

# Pre-requisites:
You need to install both Nmap and Metasploit. It is recommended to install Metasploit in WSL,
1. Install Nmap for Windows:  https://nmap.org/download
2. Setup WSL (Simply type "wsl --install" in powershell)
3. Open WSL and install Metasploit using the standard Linux installation guide from this link: https://docs.rapid7.com/metasploit/installing-the-metasploit-framework/
4. Spin up the Metasploit JSON RPC Server: https://docs.metasploit.com/docs/using-metasploit/advanced/RPC/how-to-use-metasploit-json-rpc.html

# Running the app
Pre-built binaries can be found in the releases section of this repository. You can also build the app from the source using Visual Studio 2026.

Simply extract the zip file and run the Tempest.exe file. Enter the Metasploit URL and your machine's IP address. Then add the target IP address/es and click Start Scan.