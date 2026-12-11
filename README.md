# ISO_Malicious_Software_Intelligence 
This PowerShell Script utility (v1.3.28) assists ISO in identifying known malicious software, compromised packages, and software supply chain attacks prior to departmental software adoption.

The utility uses an intelligence-driven assessment methodology that emphasizes credible, traceable and verifiable evidence to minimize unnecessary false-positive investigations.

<h2>1. Intelligence Sources</h2>

The utility leverages multiple intelligence sources to identify reported malicous software and supporting security evidence.

<pre>  a. <b>OSV (Open Source Vulnerabilities - https://osv.dev/)</b> - Queries package names and versions to identify known malware advisories and reported incidents. <br/>
  b. <b>OpenSSF Malicious Packages</b> - Identifies documented malicous packages through MAL advisory records. <br/>
  c. <b>GitHub Advisory Database (https://github.com/advisories)</b> - Queries malware-specific advisories associated with package names and versions. <br/>
  d. <b>GitHub Repository Security Advisories</b> - Reviews published repository advisories for reported malicous activity or compromise. <br/>
  e. <b>GitHub Issues and Pull Requests</b> - Searches public repository discussions for malware, compromise and supply chain attack indicators. <br/>
  f. <b>OpenSSF Scorecard (https://scorecard.dev/)</b> - Retrieves repository security posture information to support supply chain risk evaluation. <br/>
  g. <b>Github Repository metadata</b> - Retrieves repository identity, commit information and reported signature verification status. <br/>
  h. <b>Github Dependency Graph SBOM</b> - Retrieves available default-branch dependency inventory as supplemental evidence. Additional identifiable versions are screened for reported malware.<br/>
  i. <b>Official Package registries</b> - Verifies package version availability or published metadata to identify integrity discrepancies. <br/>
  j. <b>Google Search (Manual)</b> - Generates targeted search queries to help assessors discover additional malware reports and incidents. <br/>
  k. <b>VirusTotal (Manual)</b> - Provides available SHA-1 or SHA-256 registry hashes for manual malware reputation research and assessor validation. </pre><br/>

<h2>2. Security by Design and Limitations</h2>

The utility uses read-only API inspection. It does not clone repositories, download package artifacts, install packages, compile or execute third-party code, or upload files to VirusTotal.

It focuses on known malicous software intelligence rather than heuristic-based malware detection. Previously unkonwn malware, unresolved dependencies and uninspected binaries may not be detected.

Note: The absence of known malicious intelligence does not establish that software is malware-free or approved for department use.

<h2>3. How to execute PS1:</h2>

a. Extract the downloaded PS1 file. <br/>
b. Change the directory / location where the downloaed PS1 file is located. <br/>
c. Run the following commands in Windows CMD: <br/>
   <pre>     powershell.exe -NoProfile -Command "Unblock-File -LiteralPath '.\ISO-Malicious-Software-Intelligence-v1.3.28.ps1'" <br/>
     powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File ".\ISO-Malicious-Software-Intelligence-v1.3.28.ps1"</pre>

<h2>4. Test cases:</h2>

a. GitHub Repository Assessment: <br/>
    - https://github.com/spring-projects/spring-petclinic <br/>
    - https://github.com/cdcai/towerscout; Tag: v0.1.3-rc.1 <br/>
    - https://github.com/chartjs/Chart.js; Tag: v2.9.4 <br/><br/>
b. Individual Package Assessment: <br/>
    - npm; flatmap-stream; v0.1.1 <br/>
    - npm; lodash; v4.17.21 <br/>
    - nuget; Newtonsoft.Json; v13.0.3 <br/>
    - pypi; requests; v2.32.3 <br/>
    - rubygems; rails; v7.1.3 <br/>

<h2>5. Create a GitHub Personal Access Token (PAT)</h2>

a. Create a new GitHub account <br/>
b. Goto Settings --> Developer Settings --> Fine-grained tokens
