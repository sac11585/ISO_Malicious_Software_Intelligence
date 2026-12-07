# ISO_Malicious_Software_Intelligence
This PowerShell Script utility assists ISO in identifying known malicious software, compromised packages, and software supply chain attacks prior to departmental software adoption.

The utility uses an intelligence-driven assessment methodology that emphasizes credible, traceable and verifiable evidence to minimize unnecessary false-positive investigations.

1. Intelligence Sources

Theutility leverages multiple intelligence sources to identify reported malicous software and supporting security evidence.

a. OSV (Open Source Vulnerabilities) - Queries package names and versions to identify known malware advisories and reported compromise incidents. <br/>
b. OpenSSF Malicious Packages - Identifies documented malicous packages through MAL advisory records. <br/>
c. GitHub Advisory Database - Queries malware-specific advisories associated with package names and versions. <br/>
d. GitHub Repository Security Advisories - Reviews published repository advisories for reported malicous activity or compromise. <br/>
e. GitHub Issues and Pull Requests - Searches public repository discussions for malware, compromise and supply chain attack indicators. <br/>
f. OpenSSF Scorecoard - Retrieves repository security posture information to support supply chain risk evaluation. <br/>
g. Github Repository metadata - Retrieves repository identity, commit information and reported signature verification status. <br/>
h. Official Package registries - Verifies package version availability, published metadata or assessor-supplied hashed to identify integrity discrepancies. <br/>
i. Google Search (Manual) - Generates targeted search queries to help assessors discover additional malware reports, security research and supply chain incidents. <br/>
j. VirusTotal (Manual) - Provides available SHA-1 or SHA-256 registry hashes for manual malware reputation research and assessor validation. <br/>

2. Security by Deisgn and Limitations

The utility does not clone repositories, install packages, compile or execute third-party code, or upload files to VirusTotal.

It focuses on known malicous software intelligence rather than heuristic-based malware detection. Previously unkonwn malware, unresolved dependencies and uninspected binaries may not be detected.

Note: The absence of known malicious intelligence does not establish that software is malware-free or approved for department use.

3. How to execture PS1 in PowerShell app:

a. Extract the downloaded PS1 file. <br/>
b. Change the directory / location where the downloaed PS1 file is located. <br/>
c. Set-ExecutionPolicy -ExecutionPolicy RemoteSigned - Scope Process <br/>
d. Unblock-File -LiteralPath ".\ISO-Malicious-Software-Intelligence-v1.3.4.ps1" <br/>
e. .\ISO-Malicious-Software-Intelligence-v1.3.4.ps1

