# Windows PowerShell 5.1 / Windows Forms. Static discovery only.
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$ErrorActionPreference='Stop'
# Known incident intelligence: public identifiers only; no repository code or credentials sent.
function New-IntelRow($sourceName,$subject,$state,$id='',$detail='',$link='',$metadata=$null){
 [pscustomobject]@{Authentication=$(if($sourceName -in @('GitHub repository advisories','GitHub global malware','Public incident search (GitHub)')){$githubState['LastMode']}else{'Not applicable'});Source=$sourceName;Subject=$subject;Status=$state;Advisory=$id;Detail=$detail;Reference=$link;Severity=[string]$metadata.severity;CVE=[string]$metadata.cve_id;CVSS=[string]$metadata.cvss.score;Published=[string]$metadata.published_at;Updated=[string]$metadata.updated_at;AffectedVersions=(@($metadata.vulnerabilities|ForEach-Object { $_.vulnerable_version_range }) -join '; ');CheckedUTC=[DateTime]::UtcNow.ToString('o')}
}
function Get-GitHubFailure($record){
 $m=$record.Exception.Message
 if($m -like 'GitHub API:*'){return $m}
 return 'GitHub API: request failed; connectivity or service error. No malware conclusion.'
}
function Update-GitHubBudget($headers,$mode,$resource){
 if(!$headers){return}
 $r=[string]$headers['x-ratelimit-resource'];if($r -in @('core','search')){$resource=$r}
 if($resource -notin @('core','search')){return}
 if([string]$headers['x-ratelimit-limit'] -match '^\d+$' -and [string]$headers['x-ratelimit-remaining'] -match '^\d+$' -and [string]$headers['x-ratelimit-reset'] -match '^\d+$'){
  $githubState["$mode/$resource"]=@{Limit=[int]$headers['x-ratelimit-limit'];Remaining=[int]$headers['x-ratelimit-remaining'];Reset=[long]$headers['x-ratelimit-reset']}
 }
}
function Invoke-IntelRequest($uri,$body=$null,[switch]$Anonymous){
 $argsMap=@{Uri=$uri;TimeoutSec=15;ErrorAction='Stop';MaximumRedirection=0;Headers=@{'User-Agent'='ISO-Assessment/2.33.17';Accept='application/json'}}
 if($null -ne $body){$argsMap.Method='Post';$argsMap.ContentType='application/json';$argsMap.Body=($body|ConvertTo-Json -Depth 12 -Compress)}
 $u=[uri]$uri
 if($u.Scheme -ne 'https' -or $u.Host -ne 'api.github.com' -or !$u.IsDefaultPort -or $u.UserInfo){return Invoke-RestMethod @argsMap}
 $mode=if($githubToken -and !$Anonymous){'Authenticated'}else{'Unauthenticated'}
 $githubState['LastMode']=$mode
 $resource=if($u.AbsolutePath.StartsWith('/search/')){'search'}elseif($u.AbsolutePath -eq '/rate_limit'){'status'}else{'core'}
 $key="$mode/$resource";$now=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
 $budget=$githubState[$key];$block=$githubState["$mode/block"]
 if($block -and $block.Until -gt $now){throw $block.Message}
 if($budget -and $budget.Remaining -eq 0 -and $budget.Reset -gt $now){throw ('GitHub API: '+$mode+' '+$resource+' allowance exhausted ('+$budget.Limit+' requests). Resets '+[DateTimeOffset]::FromUnixTimeSeconds($budget.Reset).ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss zzz')+' / '+[DateTimeOffset]::FromUnixTimeSeconds($budget.Reset).ToString('u')+'.')}
 if($mode -eq 'Authenticated'){$argsMap.Headers.Authorization='Bearer '+$githubToken}
 $argsMap.Headers.Accept='application/vnd.github+json';$argsMap.Headers['X-GitHub-Api-Version']='2022-11-28'
 $githubState["$mode/count"]=[int]$githubState["$mode/count"]+1
 try{
  $response=Invoke-WebRequest @argsMap -UseBasicParsing
  Update-GitHubBudget $response.Headers $mode $resource
  $data=ConvertFrom-Json -InputObject $response.Content
  if($resource -eq 'status'){foreach($r in @('core','search')){$b=$data.resources.$r;if($b){$githubState["$mode/$r"]=@{Limit=[int]$b.limit;Remaining=[int]$b.remaining;Reset=[long]$b.reset}}}}
  return $data
 }catch{
  $resp=$_.Exception.Response;$code=0;$headers=$null
  if($resp){$code=[int]$resp.StatusCode;$headers=$resp.Headers;Update-GitHubBudget $headers $mode $resource}
  $budget=$githubState[$key];$message='GitHub API: request failed; connectivity or service error.'
  if($code -eq 401){$message='GitHub API: authentication rejected; correct or clear the PAT.'}
  elseif($code -in @(403,429)){
   if($headers -and [string]$headers['x-ratelimit-remaining'] -eq '0' -and $budget){$message='GitHub API: '+$mode+' '+$resource+' allowance exhausted ('+$budget.Limit+' requests). Resets '+[DateTimeOffset]::FromUnixTimeSeconds($budget.Reset).ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss zzz')+' / '+[DateTimeOffset]::FromUnixTimeSeconds($budget.Reset).ToString('u')+'.'}
   elseif($code -eq 429 -or ($headers -and $headers['Retry-After']) -or $_.ErrorDetails.Message -match 'secondary rate limit|abuse detection'){
    $wait=60;$exact=$false;if($headers -and [string]$headers['Retry-After'] -match '^\d+$'){$wait=[Math]::Max(1,[int]$headers['Retry-After']);$exact=$true}
    $message='GitHub API: secondary rate limit. '+$(if($exact){"Retry after $wait seconds."}else{'Exact recovery unknown; wait at least 60 seconds.'})
    $githubState["$mode/block"]=@{Until=$now+$wait;Message=$message}
   }else{$message='GitHub API: access denied (HTTP 403); verify permissions.'}
  }elseif($code -eq 422){$message='GitHub API: HTTP 422; search validation failed or repository is inaccessible. Check query and permissions; not evidence of rate limit exhaustion.'
   try{$err=ConvertFrom-Json -InputObject $_.ErrorDetails.Message -ErrorAction Stop;$safe=@($err.message; $err.errors | ForEach-Object {if($_){@($_.resource,$_.field,$_.code,$_.message) -join ' '}}) -join ' ';if($githubToken){$safe=$safe.Replace($githubToken,'[REDACTED]')};if($safe){$message+=' '+$safe.Substring(0,[Math]::Min(500,$safe.Length))}}catch{}
  }elseif($code){$message="GitHub API: HTTP $code; check endpoint or service availability."}
  $githubState['LastError']=$message
  throw $message
 }
}
function Get-OSVIntel($query,$subject){
 try{
  $response=Invoke-IntelRequest 'https://api.osv.dev/v1/query' $query
  if($null -eq $response){throw 'Empty response'}
  $hits=@($response.vulns|Where-Object {$_ -and !$_.withdrawn -and ($_.id -like 'MAL-*' -or @($_.aliases|Where-Object {$_ -like 'MAL-*'}).Count)})
  if(!$hits.Count){New-IntelRow 'OSV / OpenSSF' $subject 'No known match' '' 'No active MAL advisory returned for this identifier; coverage limited.';return}
  foreach($hit in $hits){New-IntelRow 'OSV / OpenSSF' $subject 'Reported malicious match' $hit.id 'Exact query returned a malware advisory; validate source and affected version.' ('https://osv.dev/vulnerability/'+$hit.id)}
 }catch{New-IntelRow 'OSV / OpenSSF' $subject 'Unable to verify' '' 'Request failed or response unavailable.'}
}
function Get-GlobalMalwareIntel($ecosystem,$name,$version=''){
 $subject=if($version){"${ecosystem}:${name}@$version"}else{$name}
 $affects=if($version){"$name@$version"}else{$name}
 $uri='https://api.github.com/advisories?type=malware&is_withdrawn=false&per_page=100&affects='+[uri]::EscapeDataString($affects)
 if($ecosystem){$uri+='&ecosystem='+[uri]::EscapeDataString($ecosystem)}
 try{
  $rows=@(Invoke-IntelRequest $uri | Where-Object {$_})
  if(!$rows.Count){New-IntelRow 'GitHub global malware' $subject 'No known match' '' 'No active package advisory returned; repository names are not reliable package identities.'}
  foreach($a in $rows){if(!$a.withdrawn_at){New-IntelRow 'GitHub global malware' $subject 'Potential match' $a.ghsa_id ('Verify package identity, affected version and original incident. '+[string]$a.summary) $a.html_url $a}}
  if($rows.Count -ge 100){New-IntelRow 'GitHub global malware' $subject 'Unable to verify' '' 'First page only; additional results may exist.'}
 }catch{New-IntelRow 'GitHub global malware' $subject 'Unable to verify' '' (Get-GitHubFailure $_)}
}
function Get-PublicIncidentIntel($owner,$repo,$revision,$commit){
 $identity="$owner/$repo"
 # Explicit type qualifiers are required for fine-grained PAT searches.
 $seen=@{}
 foreach($kind in @('issue','pull-request')){
 foreach($term in @('malware','compromised','"supply chain"')){
  $q="repo:$identity is:$kind in:title,body $term"
  try{
   $searchUri='https://api.github.com/search/issues?per_page=20&q='+[uri]::EscapeDataString($q)
   $r=Invoke-IntelRequest $searchUri
   if($null -eq $r.total_count){throw 'Unexpected response'}
   foreach($item in @($r.items|Where-Object {$_})){ $leadKey=[string]$item.html_url;if(!$leadKey){$leadKey=[string]$item.id};if($leadKey -and $seen.ContainsKey($leadKey)){continue};if($leadKey){$seen[$leadKey]=$true};New-IntelRow 'Public incident search (GitHub)' $identity 'Potential match' '' ("Unverified public $kind (search: $term); confirm incident and revision: "+[string]$item.title) $item.html_url}
   if(!$r.total_count -and !$r.incomplete_results){New-IntelRow 'Public incident search (GitHub)' $identity 'No known match' '' ("No indexed $kind for $term; not a comprehensive incident search.")}
   if($r.incomplete_results -or $r.total_count -gt 20){New-IntelRow 'Public incident search (GitHub)' $identity 'Unable to verify' '' ("Search incomplete or capped at 20 results for $kind / $term.")}
  }catch{New-IntelRow 'Public incident search (GitHub)' $identity 'Unable to verify' '' ("Search $kind / ${term}: "+(Get-GitHubFailure $_))}
 }
 }
 $query='"'+$identity+'" (malware OR compromised OR "supply chain attack")'
 New-IntelRow 'Public incident search (web)' $identity 'Manual research suggested' '' "Review original maintainer, CISA and researcher disclosures; revision: $revision; commit: $commit. Web search not executed automatically." ('https://www.google.com/search?q='+([uri]::EscapeDataString($query).Replace('(','%28').Replace(')','%29')))
}
function Get-RepositoryIntel($url,$revision,$commit){
 $subject="$url | $revision | $commit"
 if($url -notmatch '^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/?$'){New-IntelRow 'Repository identity' 'Local folder' 'Unable to verify' '' 'Remote origin not verified; no repository identifier sent.';return}
 $owner=$Matches[1];$repo=$Matches[2] -replace '\.git$',''
 New-IntelRow 'Repository identity' $subject 'Revision resolved' '' 'Git checkout HEAD; not proof of publisher trust or artifact integrity.'
 try{
  $advisories=@(Invoke-IntelRequest "https://api.github.com/repos/$owner/$repo/security-advisories?per_page=100" | Where-Object {$_})
  if(!$advisories.Count){New-IntelRow 'GitHub repository advisories' "$owner/$repo" 'No known match' '' 'No public repository advisory returned; not a malware clearance.'}
  foreach($a in $advisories){New-IntelRow 'GitHub repository advisories' "$owner/$repo" 'Potential match' $a.ghsa_id ('Repository advisory; manually verify incident type and affected revision. '+[string]$a.summary) $a.html_url $a}
  if($advisories.Count -ge 100){New-IntelRow 'GitHub repository advisories' "$owner/$repo" 'Unable to verify' '' 'Only first 100 advisories checked.'}
 }catch{New-IntelRow 'GitHub repository advisories' "$owner/$repo" 'Unable to verify' '' (Get-GitHubFailure $_)}
 Get-GlobalMalwareIntel '' "$owner/$repo"
 Get-GlobalMalwareIntel '' $repo
 Get-PublicIncidentIntel $owner $repo $revision $commit
 if($commit -match '^[a-fA-F0-9]{40}$'){Get-OSVIntel @{commit=$commit} $commit}else{New-IntelRow 'OSV commit' $subject 'Unable to verify' '' 'No supported commit SHA.'}
}
function Get-StaticIntel($root,$result){
 $seen=@{};$limit=100;$skipped=0
 foreach($row in @($result.Rows|Where-Object {$_.Path -match '(^|[\\/])(requirements[^\\/]*\.txt|package-lock\.json|npm-shrinkwrap\.json)$'}|Sort-Object Path -Unique)){
  try{
   $path=Join-Path $root $row.Path;$file=Get-Item -LiteralPath $path
   if($file.Length -gt 2097152 -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)){ $skipped++;continue }
   $candidates=@()
   if($file.Name -like 'requirements*.txt'){
    foreach($line in Get-Content -LiteralPath $path){if($line -match '^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)\s*==\s*([0-9][A-Za-z0-9.+!_-]*)\s*(?:#.*)?$'){$candidates+=@([pscustomobject]@{Ecosystem='PyPI';Name=$Matches[1];Version=$Matches[2]})}elseif($line.Trim() -and !$line.Trim().StartsWith('#')){$skipped++}}
   }else{
    $lock=Get-Content -LiteralPath $path -Raw|ConvertFrom-Json
    if(!$lock.packages){$skipped++;continue}
    foreach($p in $lock.packages.PSObject.Properties){if($p.Name -match '(?:^|/)node_modules/((?:@[^/]+/)?[^/]+)$'){$name=$Matches[1];$v=[string]$p.Value.version;if(!$p.Value.link -and $v -match '^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.+-]+)?$' -and $name -match '^(?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+$'){$candidates+=@([pscustomobject]@{Ecosystem='npm';Name=$name;Version=$v})}else{$skipped++}}}
   }
   foreach($c in $candidates){$key="$($c.Ecosystem)|$($c.Name)|$($c.Version)";if(!$seen.ContainsKey($key)){$seen[$key]=$c}}
  }catch{$skipped++}
 }
 $items=@($seen.Values|Sort-Object Ecosystem,Name,Version);$selected=@($items|Select-Object -First $limit)
 # Batch endpoint returns IDs only; MAL records require manual detail verification.
 for($i=0;$i -lt $selected.Count;$i+=50){
  $batch=@($selected|Select-Object -Skip $i -First 50);$queries=@($batch|ForEach-Object {@{package=@{ecosystem=$_.Ecosystem;name=$_.Name};version=$_.Version}})
  try{
   $response=Invoke-IntelRequest 'https://api.osv.dev/v1/querybatch' @{queries=$queries}
   if(@($response.results).Count -ne $batch.Count){throw 'Unexpected response count'}
   for($j=0;$j -lt $batch.Count;$j++){
    $c=$batch[$j];$subject="$($c.Ecosystem):$($c.Name)@$($c.Version)";$hits=@($response.results[$j].vulns|Where-Object {$_.id -like 'MAL-*'})
    if(!$hits.Count){New-IntelRow 'OSV / OpenSSF' $subject 'No known match' '' 'No MAL ID returned; declared or locked version only.'}
    foreach($hit in $hits){New-IntelRow 'OSV / OpenSSF' $subject 'Potential match' $hit.id 'MAL ID returned; verify active/withdrawn status and affected version before proceeding.' ('https://osv.dev/vulnerability/'+$hit.id)}
   }
  }catch{foreach($c in $batch){New-IntelRow 'OSV / OpenSSF' "$($c.Ecosystem):$($c.Name)@$($c.Version)" 'Unable to verify' '' 'Batch request failed or response incomplete.'}}
 }
 foreach($group in @($selected|Group-Object Ecosystem)){
  $eco=if($group.Name -eq 'PyPI'){'pip'}else{'npm'}
  $entries=@($group.Group)
  for($k=0;$k -lt $entries.Count;$k+=10){
   $chunk=@($entries|Select-Object -Skip $k -First 10)
   $affects=($chunk|ForEach-Object {[uri]::EscapeDataString("$($_.Name)@$($_.Version)")}) -join ','
   $subject=($chunk|ForEach-Object {"$($_.Name)@$($_.Version)"}) -join '; '
   try{
    $rows=@(Invoke-IntelRequest ('https://api.github.com/advisories?type=malware&is_withdrawn=false&per_page=100&ecosystem='+$eco+'&affects='+$affects)|Where-Object {$_})
    if(!$rows.Count){New-IntelRow 'GitHub global malware' $subject 'No known match' '' 'No active malware advisory returned for this package-version batch.'}
    foreach($a in $rows){if(!$a.withdrawn_at){New-IntelRow 'GitHub global malware' $subject 'Potential match' $a.ghsa_id ('Verify affected package and version: '+[string]$a.summary) $a.html_url $a}}
    if($rows.Count -ge 100){New-IntelRow 'GitHub global malware' $subject 'Unable to verify' '' 'First page only; additional results may exist.'}
   }catch{New-IntelRow 'GitHub global malware' $subject 'Unable to verify' '' (Get-GitHubFailure $_)}
  }
 }
 New-IntelRow 'Coverage' 'Static dependencies' 'Partial coverage' '' "Checked candidates: $($selected.Count) of $($items.Count); skipped entries/files: $skipped. Only exact requirements pins and npm v2/v3 lock entries supported. Other ecosystems, ranges, assets and unresolved dependencies not assessed."
}
function Get-IntelSummary {
 $rows=@($script:sections['Known malicious intelligence']|Where-Object {$_})
 if(!$rows.Count){return 'Not assessed. Discover a repository.'}
 $intelMatches=@($rows|Where-Object {$_.Status -in @('Reported malicious match','Potential match')});$unknown=@($rows|Where-Object Status -eq 'Unable to verify')
 $state=if($intelMatches.Count){'Review required before scanning'}elseif($unknown.Count){'Unable to verify all checks'}else{'No known match in checked identifiers'}
 $all=$rows;$advisoryCount=@($all|Where-Object {$_.Source -eq 'GitHub repository advisories' -and $_.Status -eq 'Potential match'}).Count;$leadCount=@($all|Where-Object {$_.Source -eq 'Public incident search (GitHub)' -and $_.Status -eq 'Potential match'}).Count;$malwareCount=@($all|Where-Object {$_.Status -eq 'Reported malicious match' -or ($_.Source -eq 'GitHub global malware' -and $_.Status -eq 'Potential match')}).Count
 $lines=@($state,"Repository advisories: $advisoryCount | Public incident leads: $leadCount | Malware advisory matches: $malwareCount | Unavailable checks: $($unknown.Count)")
 foreach($label in @('GitHub repository advisories','GitHub global malware','OSV commit','OSV / OpenSSF dependencies','Public incident search (GitHub)')){
  $group=@(switch($label){'OSV commit' {$rows|Where-Object {$_.Source -eq 'OSV commit' -or ($_.Source -eq 'OSV / OpenSSF' -and $_.Subject -match '^[a-fA-F0-9]{40}$')}} 'OSV / OpenSSF dependencies' {$rows|Where-Object {$_.Source -eq 'OSV / OpenSSF' -and $_.Subject -notmatch '^[a-fA-F0-9]{40}$'}} default {$rows|Where-Object Source -eq $label}})
  $m=@($group|Where-Object {$_.Status -in @('Reported malicious match','Potential match')}).Count;$u=@($group|Where-Object Status -eq 'Unable to verify').Count
  $outcome=if(!$group.Count){'Not assessed'}elseif($m -or $u){"Matches: $m; unavailable: $u"}else{'No known match'}
  $lines+="${label}: $outcome"
 }
 foreach($r in @($rows|Where-Object {$_.Source -in @('Repository identity','Coverage')})){$lines+="$($r.Subject): $($r.Detail)"}
 $lines+='Partial intelligence only. No match is not proof of safety. See Malware Intelligence tab or HTML/CSV for individual checks.'
 $lines -join "`r`n"
}
function Update-IntelPanel {
 $intelText.Text=Get-IntelSummary
 if($intelGrid){Update-IntelDetails}
 $researchButton.Enabled=(@($script:sections['Known malicious intelligence']|Where-Object {$_.Source -eq 'Public incident search (web)' -and $_.Status -eq 'Manual research suggested'}).Count -gt 0)
}

function Discover($root) {
 $rows = New-Object 'System.Collections.Generic.List[object]'
 $rules = @(
 @('^requirements.*\.txt$|^setup\.(py|cfg)$','Python / pip','Full SCA'),
 @('^pyproject\.toml$','Python project','Inspect build backend and lock file'),
 @('^poetry\.lock$|^Pipfile\.lock$','Python lock file','Evaluate Quick SCA'),
 @('^Pipfile$','Pipenv','Resolve or inspect lock file'),
 @('^package\.json$','JavaScript / npm ecosystem','Full SCA or supported lock-file Quick SCA'),
 @('^(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml)$','JavaScript lock file','Verify Quick SCA support for lock format'),
 @('\.(csproj|fsproj|vbproj)$|^packages\.config$','NuGet','Full SCA or supported artifact/lock scan'),
 @('^packages\.lock\.json$|^project\.assets\.json$','NuGet resolved inventory','Evaluate Quick SCA'),
 @('^pom\.xml$','Maven','Full SCA; compilation only if needed'),
 @('^build\.gradle(\.kts)?$','Gradle','Full SCA'),
 @('^go\.(mod|sum)$','Go modules','Evaluate supported Go collector'),
 @('^Cargo\.(toml|lock)$','Cargo','Verify collector support'),
 @('^composer\.(json|lock)$','Composer','Verify collector support'),
 @('^Gemfile(\.lock)?$','Bundler','Verify collector support'),
 @('^Dockerfile.*$|^Containerfile.*$|^.*compose.*\.ya?ml$','Container configuration','Assess actual container image and OS packages'),
 @('\.(dll|exe|jar|war|so|dylib|whl|nupkg|a|lib|zip|tgz|gz)$','Binary or archive','Artifact SCA where supported; integrity review'),
 @('\.(pt|pth|onnx|safetensors|pkl|gguf)$','Model or serialized artifact','Model provenance, licensing and safe loading review'),
 @('^\.gitmodules$','Git submodule','Review external repository separately'),
 @('\.(ps1|sh|bat|cmd|psd1)$','Script or module','Review downloads, execution and external modules'),
 @('^\.ruby-version$|^\.python-version$|^\.nvmrc$|^\.node-version$|^global\.json$|^\.tool-versions$|^runtime\.txt$','Runtime configuration','Validate required runtime'),
 @('^LICENSE.*$|^COPYING.*$|^NOTICE.*$','License evidence','Review license obligations')
 )
 $runtime=New-Object 'System.Collections.Generic.List[object]'; $commands=New-Object 'System.Collections.Generic.List[object]'; $licenses=New-Object 'System.Collections.Generic.List[object]'; $langs=@{}; $stack=New-Object 'System.Collections.Generic.Stack[string]'; $stack.Push($root); $count=0; $warnings=@()
 while($stack.Count -gt 0){
  $dir=$stack.Pop()
  try {$items=Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop} catch {$warnings += "Unreadable directory: $dir"; continue}
  foreach($f in $items){
   if($f.Attributes -band [IO.FileAttributes]::ReparsePoint){$warnings += "Skipped link: $($f.FullName)";continue}
   if($f.PSIsContainer){if($f.Name -ne '.git'){$stack.Push($f.FullName)};continue}
   $count++; $rel=$f.FullName.Substring($root.Length).TrimStart([char[]]@('\','/'))
   $ext=$f.Extension.ToLowerInvariant(); if($ext -in @('.py','.js','.jsx','.ts','.tsx','.cs','.java','.kt','.go','.rs','.php','.rb','.ps1','.sh','.c','.cpp','.h','.swift','.vb')){if(!$langs.ContainsKey($ext)){$langs[$ext]=0};$langs[$ext]++}
   if($count % 100 -eq 0){$progressState.Stage="Identifying dependency files: $count files inspected..."}
   $interesting=$f.Name -match '^(Dockerfile|Containerfile|package\.json$|pyproject\.toml$|setup\.(py|cfg)$|\.python-version$|\.nvmrc$|\.node-version$|global\.json$|\.tool-versions$|runtime\.txt$|LICENSE|COPYING|NOTICE|pom\.xml$|build\.gradle|.*compose.*\.ya?ml$)' -or $ext -in @('.ps1','.sh','.cmd','.bat','.psd1','.csproj','.fsproj','.vbproj')
   if($interesting){
    if($f.Length -gt 1048576){$warnings += "Content inspection skipped (over 1 MiB): $rel"}
    else{try{
     $content=Get-Content -LiteralPath $f.FullName -Raw -ErrorAction Stop
     if($null -eq $content){$content=''}
     $lineNo=0
     foreach($line in ($content -split '\r?\n')){
      $lineNo++
      if($line -match '^\s*FROM\s+(?:--platform=\S+\s+)?(?:[\w.-]+/)*(python|node|openjdk|eclipse-temurin|golang|rust|mcr\.microsoft\.com/dotnet/sdk):([^\s@]+)'){
       $runtime.Add([pscustomobject]@{Runtime=$Matches[1];Version=$Matches[2];Basis='Container image tag (inferred)';Path=$rel;Line=$lineNo})
      }
      if($line -match '^\s*(requires-python|python_requires|python)\s*=\s*["'']([^"'']+)'){
       $runtime.Add([pscustomobject]@{Runtime='Python';Version=$Matches[2];Basis='Declared setting; verify scope';Path=$rel;Line=$lineNo})
      }
      if($line -match '<TargetFrameworks?>([^<]+)' -or $line -match '<java.version>([^<]+)'){
       $runtime.Add([pscustomobject]@{Runtime='Build target';Version=$Matches[1];Basis='Declared project target';Path=$rel;Line=$lineNo})
      }
      if($line -match '(?i)\b(pip3?\s+install|npm\s+(?:ci|install)|yarn\s+install|pnpm\s+install|apt(?:-get)?\s+install|apk\s+add|dnf\s+install|yum\s+install|curl|wget|Invoke-WebRequest|Invoke-RestMethod|Install-Module|dotnet\s+restore|git\s+clone)\b'){
       $commands.Add([pscustomobject]@{Path=$rel;Line=$lineNo;Indicator=$Matches[1];Review='Inspect command and continuation lines; verify provenance and scan coverage'})
      }
     }
     if($f.Name -eq 'package.json'){try{$j=ConvertFrom-Json -InputObject $content;foreach($key in @('node','npm','yarn','pnpm')){if($j.engines -and $j.engines.$key){$runtime.Add([pscustomobject]@{Runtime=$key;Version=[string]$j.engines.$key;Basis='Declared engines requirement';Path=$rel;Line=''})}}}catch{$warnings += "Invalid package.json: $rel"}}
     if($f.Name -in @('.python-version','.nvmrc','.node-version','runtime.txt','.tool-versions','global.json')){$runtime.Add([pscustomobject]@{Runtime=$f.Name;Version=($content.Trim() | Select-Object -First 1);Basis='Runtime configuration; verify scope';Path=$rel;Line=''})}
     if($f.Name -match '^(LICENSE|COPYING|NOTICE)'){
      $id='Unknown / manual review';$flag='Confirm scope and obligations'
      if($content -match '(?i)Attribution.NonCommercial.ShareAlike|CC BY-NC-SA|creativecommons.org/licenses/by-nc-sa'){$id='Possible CC BY-NC-SA';$flag='Review noncommercial and share-alike terms'}
      elseif($content -match 'GNU AFFERO GENERAL PUBLIC LICENSE'){$id='Possible AGPL';$flag='Review network copyleft obligations'}
      elseif($content -match 'GNU GENERAL PUBLIC LICENSE'){$id='Possible GPL';$flag='Review copyleft obligations'}
      elseif($content -match 'Apache License\s+Version 2\.0'){$id='Possible Apache-2.0'}
      elseif($content -match 'Permission is hereby granted, free of charge'){$id='Possible MIT'}
      $licenses.Add([pscustomobject]@{Path=$rel;Candidate=$id;Review=$flag})
     }
    }catch{$warnings += "Content inspection failed: $rel"}}
   }
   foreach($r in $rules){if($f.Name -match $r[0]){
    $hint=''; if($f.Length -le 262144 -and ($r[1] -in @('Container configuration','Runtime configuration','Python project','JavaScript / npm ecosystem','NuGet','Maven','Gradle'))){
     try {$lines=Get-Content -LiteralPath $f.FullName -TotalCount 500; $hint=($lines | Where-Object {$_ -match '^\s*FROM\s|requires-python|python_requires|TargetFramework|"engines"|"node"\s*:|java.version|sourceCompatibility|"sdk"|^\s*python\s*='} | Select-Object -First 8) -join ' | '; if($r[1] -eq 'Runtime configuration'){$hint=($lines|Select-Object -First 8)-join ' | '}}catch{$warnings += "Cannot read: $rel"}
    }
    $rows.Add([pscustomobject]@{Path=$rel;Category=$r[1];Recommendation=$r[2];Evidence=$hint})
   }}
   if($rel -match '(^|[\\/])(vendor|third.party|node_modules|site-packages|external|libs)([\\/]|$)'){$rows.Add([pscustomobject]@{Path=$rel;Category='Potential bundled dependency';Recommendation='Review provenance and unmanaged components';Evidence=''})}
  }
 }
 [pscustomobject]@{Rows=$rows;Runtimes=$runtime;Commands=$commands;Licenses=$licenses;Languages=(($langs.GetEnumerator()|Sort-Object Name|ForEach-Object {"$($_.Name): $($_.Value)"}) -join ', ');Count=$count;Warnings=$warnings}
}
function Get-Plan($r){
 $spec=@(
 @('Python dependencies','Python / pip|Python project|Python lock file|Pipenv','Full SCA for pip; verify other collector and lock support'),
 @('JavaScript dependencies','JavaScript','Full SCA or supported lock-file Quick Scan'),
 @('.NET dependencies','NuGet','Full SCA or supported resolved inventory scan'),
 @('Java dependencies','Maven|Gradle','Full SCA; verify build requirements'),
 @('Other managed dependencies','Go modules|Cargo|Composer|Bundler','Verify supported collector and resolution requirements'),
 @('Container security','Container configuration','Assess actual deployed image, OS packages and configuration'),
 @('Bundled components','Potential bundled dependency|Git submodule','Identify upstream versions, provenance, licenses and additional SCA coverage'),
 @('Source and scripts','Script or module','SAST where supported and targeted manual review'),
 @('Binary artifacts','Binary or archive','Artifact SCA where supported; verify integrity'),
 @('Model artifacts','Model or serialized artifact','Review model provenance, license and safe loading'),
 @('Licensing','License evidence','SCA license analysis and manual scope review'))
 foreach($s in $spec){$hits=@($r.Rows|Where-Object {$_.Category -match $s[1]});if($hits.Count){[pscustomobject]@{Activity=$s[0];Recommendation=$s[2];EvidenceCount=$hits.Count;Status='Not performed'}}}
 if($r.Commands.Count){[pscustomobject]@{Activity='External installation and downloads';Recommendation='Review commands and continuation lines; include dependencies outside manifests';EvidenceCount=$r.Commands.Count;Status='Not performed'}}
 if($r.Languages -and -not @($r.Rows|Where-Object Category -eq 'Script or module').Count){[pscustomobject]@{Activity='Source code';Recommendation='SAST where supported and manual review';EvidenceCount='See overview';Status='Not performed'}}
}
function Get-Bundles($r){
 $r.Rows|Where-Object Category -eq 'Potential bundled dependency'|ForEach-Object {
  $parts=$_.Path -split '[\\/]';$i=0;while($i -lt $parts.Count -and $parts[$i] -notmatch '^(vendor|third.party|node_modules|site-packages|external|libs)$'){$i++}
  $end=[Math]::Min($i+1,$parts.Count-2);if($end -lt $i){$end=$i};if($end -ge 0 -and $end -lt $parts.Count){($parts[0..$end] -join '\')}
 }|Group-Object|ForEach-Object {[pscustomobject]@{Candidate=$_.Name;EvidenceCount=$_.Count;Confidence='Directory heuristic; verify identity and version'}}
}
$form=New-Object Windows.Forms.Form;$form.Text='ISO Third-Party Software Assessment | v2.33.17';$form.Size=New-Object Drawing.Size(1200,800);$form.MinimumSize=New-Object Drawing.Size(850,600);$form.StartPosition='CenterScreen';$wa=[Windows.Forms.Screen]::FromPoint([Windows.Forms.Cursor]::Position).WorkingArea;$form.StartPosition='Manual';$form.Size=New-Object Drawing.Size(([int]($wa.Width*0.95)),([int]($wa.Height*0.95)));$form.Location=New-Object Drawing.Point(($wa.X+[int](($wa.Width-$form.Width)/2)),($wa.Y+[int](($wa.Height-$form.Height)/2)));$form.Font=New-Object Drawing.Font('Segoe UI',11,[Drawing.FontStyle]::Regular);$form.AutoScaleMode='Dpi'
$panel=New-Object Windows.Forms.TableLayoutPanel;$panel.Dock='Fill';$panel.ColumnCount=1;$panel.RowCount=7;$form.Controls.Add($panel)
foreach($h in @(30,36,30,36,84,44)){[void]$panel.RowStyles.Add((New-Object Windows.Forms.RowStyle([Windows.Forms.SizeType]::Absolute,$h)))};[void]$panel.RowStyles.Add((New-Object Windows.Forms.RowStyle([Windows.Forms.SizeType]::Percent,100)))
function LabelAt($text,$row){$l=New-Object Windows.Forms.Label;$l.Text=$text;$l.Dock='Fill';$panel.Controls.Add($l,0,$row)}
LabelAt 'Repository source (GitHub HTTPS URL or local folder)' 0
$source=New-Object Windows.Forms.TextBox;$source.Dock='Fill';$panel.Controls.Add($source,0,1)
LabelAt 'Optional branch, tag or commit (remote only)' 2
$ref=New-Object Windows.Forms.TextBox;$ref.Dock='Fill';$panel.Controls.Add($ref,0,3)
$bar=New-Object Windows.Forms.FlowLayoutPanel;$bar.Dock='Fill';$panel.Controls.Add($bar,0,4)
function Btn($label){$b=New-Object Windows.Forms.Button;$b.Text=$label;$b.AutoSize=$true;$bar.Controls.Add($b);$b}
$browse=Btn 'Browse local folder';$run=Btn 'Discover repository';$save=Btn 'Export HTML + CSV';$save.Enabled=$false
$status=New-Object Windows.Forms.Label;$status.Dock='Fill';$status.Text='Ready. Discovery and SCA. Use an approved isolated assessment VM.';$discoveryBar=New-Object Windows.Forms.FlowLayoutPanel;$discoveryBar.Dock='Fill';$discoveryBar.WrapContents=$false
$discoverySpinner=New-Object Windows.Forms.Panel;$discoverySpinner.Size=New-Object Drawing.Size(26,26);$discoverySpinner.Visible=$false
$discoveryProgress=New-Object Windows.Forms.Panel;$discoveryProgress.Size=New-Object Drawing.Size(100,18);$discoveryProgress.Visible=$false
$status.AutoSize=$true;$status.Dock='None';$discoveryBar.Controls.Add($discoverySpinner);$discoveryBar.Controls.Add($discoveryProgress);$discoveryBar.Controls.Add($status);$panel.Controls.Add($discoveryBar,0,5)
$tabs=New-Object Windows.Forms.TabControl;$tabs.Dock='Fill';$panel.Controls.Add($tabs,0,6)
$views=@{};$grids=@{}
foreach($name in @('Overview','Assessment plan','Runtimes','Bundled components','Install indicators','Licenses','Evidence','Warnings')){
 $page=New-Object Windows.Forms.TabPage;$page.Text=$name;$tabs.TabPages.Add($page)
 if($name -in @('Overview','Warnings')){$t=New-Object Windows.Forms.TextBox;$t.Multiline=$true;$t.ReadOnly=$true;$t.ScrollBars='Both';$t.Dock='Fill';$page.Controls.Add($t);$views[$name]=$t}
 else{$g=New-Object Windows.Forms.DataGridView;$g.Dock='Fill';$g.ReadOnly=$true;$g.AllowUserToAddRows=$false;$g.AutoSizeColumnsMode='Fill';$g.DefaultCellStyle.WrapMode='True';$g.AutoSizeRowsMode='AllCells';$page.Controls.Add($g);$grids[$name]=$g
 if($name -eq 'Evidence'){$search=New-Object Windows.Forms.TextBox;$search.Dock='Top';$page.Controls.Add($search);$search.BringToFront();$search.Add_TextChanged({if($script:result){$q=$search.Text;Set-Grid 'Evidence' @($script:result.Rows|Where-Object {($_.Path+' '+$_.Category+' '+$_.Recommendation+' '+$_.Evidence).IndexOf($q,[StringComparison]::OrdinalIgnoreCase) -ge 0})}})}}
}
function Set-Grid($name,$data){$g=$grids[$name];$g.DataSource=$null;$list=New-Object System.Collections.ArrayList;foreach($item in $data){[void]$list.Add($item)};if($list.Count){$g.DataSource=$list}}
$browse.Add_Click({$d=New-Object Windows.Forms.FolderBrowserDialog;try{if($d.ShowDialog() -eq 'OK'){$source.Text=$d.SelectedPath}}finally{$d.Dispose()}})
$run.Add_Click({
 if($script:scanProcess -or $script:busyOperation){return}
 $tabs.SelectedTab=$readyPage
 $oldPrompt=$env:GIT_TERMINAL_PROMPT
 Start-DiscoveryActivity 'Validating repository source...'
 try{
 Reset-ScanPresentation;Reset-Readiness;$script:logFolder=$null;$scopeBox.Items.Clear();[void]$scopeBox.Items.Add('Automatic repository discovery');$scopeBox.SelectedIndex=0;$scopeBox.Enabled=$false;$script:scanRoot=$null;$script:scanRecords=@();$script:reportUrl='';$openReport.Enabled=$false;$resultStatus.Text='No scan results yet.';$resultBrief.Clear();$scanOutput.Clear();$envOutput.Clear();$run.Enabled=$false;$save.Enabled=$false;$browse.Enabled=$false;$script:result=$null;$script:sections=[ordered]@{};Update-IntelDetails;foreach($g in $grids.Values){$g.DataSource=$null};foreach($v in $views.Values){$v.Clear()};$status.Text='Discovering...';$form.Refresh()
  $inputPath=$source.Text.Trim();$revision=$ref.Text.Trim()
  $payload=Invoke-DiscoveryWorker $inputPath $revision
  $root=$payload.Root;$commit=$payload.Commit;$script:intelInput=$inputPath;$script:intelRevision=$revision;$script:intelCommit=$commit;$script:scanRoot=$root;$script:result=$payload.Result
  foreach($path in @($result.Rows | Where-Object {$_.Category -eq 'Python / pip' -and $_.Path -match '(^|[\\/])requirements[^\\/]*\.txt$'} | Select-Object -ExpandProperty Path -Unique | Sort-Object)){[void]$scopeBox.Items.Add($path)}
  $scopeBox.Enabled=($scanChoice.SelectedIndex -eq 0 -and $scopeBox.Items.Count -gt 1)
  $script:sections=[ordered]@{'Assessment plan'=@(Get-Plan $result);'Runtimes'=@($result.Runtimes.ToArray());'Bundled components'=@(Get-Bundles $result);'Install indicators'=@($result.Commands.ToArray());'Licenses'=@($result.Licenses.ToArray());'Evidence'=@($result.Rows.ToArray())}
  $script:sections['Known malicious intelligence']=@($payload.Intel)
  $script:sections['GitHub API usage']=@(Get-GitHubUsage)
  Show-GitHubLimitNotice
  Update-IntelPanel
  $trace='Local folder / archive; revision unverified';if($commit -match '^[a-f0-9]{40,64}$'){$trace='Git HEAD identified; working files may differ from commit'}
  $script:summary="Source: $inputPath`r`nWorkspace: $root`r`nTraceability: $trace`r`nCommit: $commit`r`nFiles inspected: $($result.Count)`r`nEvidence records: $($result.Rows.Count)`r`nLanguage extensions: $($result.Languages)`r`nAssessment activities: $($sections['Assessment plan'].Count)`r`n`r`nDiscovery only. No vulnerability or license compliance determination. Verify collector support and deployment scope. Detailed evidence is available in exported reports."
  $script:warningText=(@('Static heuristics can miss dependencies, multiline commands and runtime requirements.','No project code executed by discovery; Git may invoke configured filters or credential helpers. Use an isolated VM.','Remote workspaces are retained for review.','No evidence does not establish absence of dependencies.')+@($result.Warnings)+@(if($trace -like 'Local*'){'Obtain a verifiable revision before finalizing assessment.'})) -join "`r`n"
  $views['Overview'].Text=$summary;$views['Warnings'].Text=$warningText;$search.Clear();foreach($key in $sections.Keys){if($grids.ContainsKey($key)){Set-Grid $key $sections[$key]}};$save.Enabled=$true;Update-ScanMethod -Assess;$tabs.SelectedTab=$readyPage
 }catch{$script:result=$null;$script:scanRoot=$null;$readyButton.Enabled=$false;$readyNote.Text='Discovery failed; readiness not assessed.';$intelText.Text='Discovery failed; intelligence assessment incomplete.';$researchButton.Enabled=$false;$status.Text='Discovery failed';$views['Warnings'].Text=$_.Exception.Message;$tabs.SelectedTab=$readyPage;$actionText.Text='Discovery failed: '+$_.Exception.Message}finally{$env:GIT_TERMINAL_PROMPT=$oldPrompt;Stop-DiscoveryActivity}
})
# Report-only helpers: encode all text and link only complete HTTPS URL fields.
function Convert-AssessmentReportTable($Rows) {
 $items=@($Rows | Where-Object { $null -ne $_ })
 if(!$items.Count){return '<p>No records available; not proof of absence.</p>'}
 $columns=@($items[0].PSObject.Properties.Name)
 $b=New-Object System.Text.StringBuilder
 [void]$b.Append('<div class="table-wrap" tabindex="0"><table><thead><tr>')
 foreach($name in $columns){[void]$b.Append('<th scope="col">'+[Net.WebUtility]::HtmlEncode($name)+'</th>')}
 [void]$b.Append('</tr></thead><tbody>')
 foreach($item in $items){
  [void]$b.Append('<tr>')
  foreach($name in $columns){
   $value=[string]$item.$name;$encoded=[Net.WebUtility]::HtmlEncode($value);$uri=$null
   if($value -match '^https://[^\s]+$' -and [Uri]::TryCreate($value,[UriKind]::Absolute,[ref]$uri) -and $uri.Scheme -eq 'https' -and !$uri.UserInfo -and $uri.Host){$encoded='<a href="'+$encoded+'" target="_blank" rel="noopener noreferrer">'+$encoded+'</a>'}
   [void]$b.Append('<td>'+$encoded+'</td>')
  }
  [void]$b.Append('</tr>')
 }
 [void]$b.Append('</tbody></table></div>');return $b.ToString()
}
function Get-AssessmentExecutiveSummary {
 $intel=@($script:sections['Known malicious intelligence']|Where-Object {$_})
 $latest=$script:scanRecords|Select-Object -Last 1
 $readiness=$script:sections['Readiness summary']|Select-Object -First 1
 $rows=[ordered]@{
  'Latest scan method'= $(if($latest){$latest.Method}else{'Not performed'})
  'Latest scan status'= $(if($latest){$latest.Status}else{'Not performed'})
  'Readiness'= $(if($readiness){$readiness.OverallStatus}else{'Not assessed'})
  'Repository advisory matches'= @($intel|Where-Object {$_.Source -eq 'GitHub repository advisories' -and $_.Status -eq 'Potential match'}).Count
  'Public incident leads (unverified)'= @($intel|Where-Object {$_.Source -eq 'Public incident search (GitHub)' -and $_.Status -eq 'Potential match'}).Count
  'Malware advisory matches'= @($intel|Where-Object {$_.Status -eq 'Reported malicious match' -or ($_.Source -eq 'GitHub global malware' -and $_.Status -eq 'Potential match')}).Count
  'Intelligence unavailable'= @($intel|Where-Object Status -eq 'Unable to verify').Count
  'Static dependency coverage'= $(($intel|Where-Object Source -eq 'Coverage'|ForEach-Object {$_.Status+' - '+$_.Detail}) -join '; ')
 }
 foreach($metric in @('Total Libraries','Vulnerable Libraries','Critical Risk Vulnerabilities','High Risk Vulnerabilities','Medium Risk Vulnerabilities','Low Risk Vulnerabilities','Unique Library Licenses','Unique Libraries With High Risk License','Unique Libraries With Medium Risk License','Unique Libraries With Low Risk License','Package Manager(s)')){
  $m=$script:sections['SCA summary']|Where-Object Metric -eq $metric|Select-Object -First 1
  $rows[$metric]=$(if($m){$m.Value}else{'Not available'})
 }
 $rows['Reported collector']=$rows['Package Manager(s)'];$rows.Remove('Package Manager(s)')
 $rows['Dependency coverage']='Unverified; review inventory and collector evidence'
 $rows['Collector evidence']=$(($script:sections['SCA collectors']|Where-Object {$_}|ForEach-Object {$_.Collector+': '+$_.Status}) -join '; ')
 $rows['Post-SCA malware intelligence']=$(($script:sections['Post-scan intelligence']|Where-Object {$_}|ForEach-Object {$_.Status+': '+$_.Detail}) -join '; ')
 foreach($key in $rows.Keys){$v=$rows[$key];if($null -eq $v -or [string]$v -eq ''){$v='Not available'};[pscustomobject]@{Measure=$key;Result=$v}}
}
function Convert-ManualIncidentResearch {
 $row=$script:sections['Known malicious intelligence']|Where-Object {$_.Source -eq 'Public incident search (web)' -and $_.Status -eq 'Manual research suggested'}|Select-Object -First 1
 $link='<p>Repository-specific Google search link: Not available.</p>'
 $uri=$null
 if($row -and [Uri]::TryCreate([string]$row.Reference,[UriKind]::Absolute,[ref]$uri) -and $uri.Scheme -eq 'https' -and $uri.Host -eq 'www.google.com' -and !$uri.UserInfo -and $uri.IsDefaultPort -and $uri.AbsolutePath -eq '/search' -and $uri.Query.StartsWith('?q=')){
  $link='<p><a href="'+[Net.WebUtility]::HtmlEncode([string]$row.Reference)+'" target="_blank" rel="noopener noreferrer">Research public security incidents (Google)</a></p>'
 }
 return ('<div class="notice"><h4>Manual public security incident research</h4><p><strong>Google public incident search:</strong> Manual review required. <strong>Google search results:</strong> Not assessed by this utility.</p><p>Automated public incident leads above are from GitHub, not Google. Review external security disclosures and research separately. Google search is not executed, retrieved or parsed automatically.</p>'+$link+'</div>')
}
function Convert-ExecutiveCards {
 $all=@(Get-AssessmentExecutiveSummary);$b=New-Object System.Text.StringBuilder
 $groups=[ordered]@{'Assessment status'=@('Latest scan method','Latest scan status','Readiness');'Software composition analysis'=@('Total Libraries','Vulnerable Libraries','Critical Risk Vulnerabilities','High Risk Vulnerabilities','Medium Risk Vulnerabilities','Low Risk Vulnerabilities');'Malware intelligence'=@('Repository advisory matches','Public incident leads (unverified)','Malware advisory matches','Intelligence unavailable');'License risk classification'=@('Unique Library Licenses','Unique Libraries With High Risk License','Unique Libraries With Medium Risk License','Unique Libraries With Low Risk License');'Coverage and limitations'=@('Reported collector','Collector evidence','Dependency coverage','Static dependency coverage','Post-SCA malware intelligence')}
 foreach($group in $groups.Keys){[void]$b.Append('<h3>'+[Net.WebUtility]::HtmlEncode($group)+'</h3><div class="metrics">');foreach($key in $groups[$group]){$r=$all|Where-Object Measure -eq $key|Select-Object -First 1;$class='metric';if($key -match 'Critical Risk|High Risk'){$class+=' high'}elseif($key -match 'Medium Risk'){$class+=' medium'};[void]$b.Append('<div class="'+$class+'"><span>'+[Net.WebUtility]::HtmlEncode($key)+'</span><strong>'+[Net.WebUtility]::HtmlEncode([string]$r.Result)+'</strong></div>')};[void]$b.Append('</div>');if($group -eq 'Malware intelligence'){[void]$b.Append((Convert-ManualIncidentResearch))}};return $b.ToString()
}
function Get-ReportIdentity {
 $latest=$script:scanRecords|Select-Object -Last 1
 $requested=if($script:intelRevision){$script:intelRevision}elseif($script:intelInput -match '^https://'){'Default branch'}else{'Not applicable (local source)'}
 $identity=[ordered]@{'Repository / source'=$script:intelInput;'Requested revision'=$requested;'Resolved commit'=$script:intelCommit;'Report generated (local)'=(Get-Date -Format o);'Latest scan time'=$(if($latest){$latest.Time}else{'Not performed'});'Utility version'='v2.33.17';'SCA method'=$(if($latest){$latest.Method}else{'Not performed'});'Reported collector'=$(($script:sections['SCA summary']|Where-Object Metric -eq 'Package Manager(s)'|Select-Object -First 1).Value)}
 foreach($key in $identity.Keys){$v=[string]$identity[$key];if(!$v){$v='Not available'};[pscustomobject]@{Measure=$key;Result=$v}}
}
function Get-ReportAnchor([string]$name){return 'section-'+($name.ToLowerInvariant() -replace '[^a-z0-9]+','-').Trim('-')}
function Get-ReportHeading([string]$name){return '<h2 id="'+(Get-ReportAnchor $name)+'">'+[Net.WebUtility]::HtmlEncode($name)+'</h2>'}
function Get-ReportContents {
 $names=@('Executive assessment summary','Repository discovery context')+@($script:sections.Keys);if($script:scanRecords.Count){$names+= 'Scan execution records (coverage unverified)'};$names+='Warnings and limitations'
 $links=foreach($name in $names){'<li><a href="#'+(Get-ReportAnchor $name)+'">'+[Net.WebUtility]::HtmlEncode($name)+'</a></li>'};return '<nav aria-label="Table of contents"><h2>Contents</h2><ul>'+($links -join '')+'</ul></nav>'
}
$save.Add_Click({$d=New-Object Windows.Forms.FolderBrowserDialog;try{if($d.ShowDialog() -ne 'OK'){return};$script:sections['GitHub API usage']=@(Get-GitHubUsage);$base=Join-Path $d.SelectedPath ('ISO-Assessment-v2.33.17-'+(Get-Date -Format 'yyyyMMdd-HHmmss')+'-'+[guid]::NewGuid().ToString().Substring(0,8));$html="<!doctype html><html><head><meta charset='utf-8'><title>ISO Third-Party Software Assessment Report v2.33.17</title><style>body{font:15px Arial,sans-serif;margin:32px;color:#183047;line-height:1.45}h1{font-size:28px}h2{margin-top:32px;border-bottom:2px solid #ccd5df;padding-bottom:6px}.table-wrap{overflow-x:auto;max-width:100%;margin-bottom:18px}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccd5df;padding:9px;text-align:left;vertical-align:top;min-width:110px;max-width:420px;overflow-wrap:anywhere;white-space:pre-wrap}th{background:#e6edf5}tbody tr:nth-child(even){background:#f5f8fb}a{color:#075a9c;text-decoration:underline}pre{white-space:pre-wrap;overflow-wrap:anywhere}.notice{border-left:4px solid #64748b;padding:12px;background:#f5f8fb}.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin-bottom:20px}.metric{border:1px solid #ccd5df;border-radius:6px;padding:14px;background:#f5f8fb;overflow-wrap:anywhere}.metric span{display:block;font-size:13px}.metric strong{display:block;font-size:18px;margin-top:5px}.metric.high strong{color:#9b2226}.metric.medium strong{color:#805500}nav ul{columns:2;padding-left:24px}h3{margin-top:24px}@media(max-width:650px){nav ul{columns:1}}</style></head><body><h1>ISO Third-Party Software Assessment Report v2.33.17</h1>$(Convert-AssessmentReportTable @(Get-ReportIdentity))$(Get-ReportContents)$(Get-ReportHeading 'Executive assessment summary')<p class='notice'>Assessment evidence only. Scan completion and no known malware match do not establish security approval, complete coverage or license compliance. Review the selected revision, collector evidence and limitations.</p>$(Convert-ExecutiveCards)$(Get-ReportHeading 'Repository discovery context')<pre>$([Net.WebUtility]::HtmlEncode($summary))</pre>"
 $script:sections['GitHub API usage']=@(Get-GitHubUsage)
 foreach($key in $sections.Keys){$data=$sections[$key];$html+=(Get-ReportHeading $key);if($data.Count){$html+=(Convert-AssessmentReportTable $data);$suffix=$key.ToLowerInvariant().Replace(' ','-');$data|ForEach-Object {$o=[ordered]@{};foreach($prop in $_.PSObject.Properties){$v=[string]$prop.Value;if($v -match '^[\s]*[=+@-]' -or $v -match '^[\t\r\n]'){$v="'"+$v};$o[$prop.Name]=$v};[pscustomobject]$o}|Export-Csv -LiteralPath "$base-$suffix.csv" -NoTypeInformation -Encoding UTF8}else{$html+='<p>No indicators detected; not proof of absence.</p>'}}
 if($script:scanRecords.Count){$html+=(Get-ReportHeading 'Scan execution records (coverage unverified)'); $html+=(Convert-AssessmentReportTable $script:scanRecords);$script:scanRecords|Export-Csv -LiteralPath "$base-scan-execution.csv" -NoTypeInformation -Encoding UTF8}
 $html+="$(Get-ReportHeading 'Warnings and limitations')<pre>$([Net.WebUtility]::HtmlEncode($warningText))</pre></body></html>";Set-Content -LiteralPath "$base.html" -Value $html -Encoding UTF8;[Windows.Forms.MessageBox]::Show("Saved HTML and nonempty section CSV reports: $base")|Out-Null
 }catch{[Windows.Forms.MessageBox]::Show($_.Exception.Message)|Out-Null}finally{$d.Dispose()}})

# Version 2 pilot: use the installed agent, not repository-provided executables.
$script:scanRecords=@();$script:scanRoot=$null;$script:scanProcess=$null
$envPage=New-Object Windows.Forms.TabPage;$envPage.Text='Environment';$tabs.TabPages.Add($envPage)
$envOutput=New-Object Windows.Forms.TextBox;$envOutput.Multiline=$true;$envOutput.ReadOnly=$true;$envOutput.ScrollBars='Both';$envOutput.Dock='Fill';$envPage.Controls.Add($envOutput)
$check=New-Object Windows.Forms.Button;$check.Text='Check installed tools';$check.Dock='Top';$check.Height=40;$envPage.Controls.Add($check);$check.BringToFront()
function Find-Installed($name){
 # Search PATH only, reject relative entries and repository-local executables.
 foreach($dir in ($env:Path -split ';')){if(!$dir -or ![IO.Path]::IsPathRooted($dir)){continue};try{$candidate=Join-Path $dir.Trim('"') $name;if(Test-Path -LiteralPath $candidate -PathType Leaf){$full=[IO.Path]::GetFullPath($candidate);if($script:scanRoot -and $full.StartsWith($script:scanRoot+'\',[StringComparison]::OrdinalIgnoreCase)){continue};return $full}}catch{}}
}
$check.Add_Click({
 $lines=@('PATH and session inventory; presence is not proof of compatibility.','Review executable paths before trusting them.','')
 foreach($n in @('srcclr.exe','srcclr.bat','srcclr.cmd','git.exe','py.exe','python.exe','node.exe','npm.cmd','dotnet.exe','java.exe','mvn.cmd','gradle.bat')){$p=Find-Installed $n;if(!$p){$p='Not found on PATH'};$lines+="$n : $p"}
 $resolved=Get-Command srcclr -ErrorAction SilentlyContinue;if($resolved){$lines+="Session srcclr: $($resolved.CommandType) -> $($resolved.Name)";if($resolved.CommandType -eq 'Alias'){$lines+="Alias target: $($resolved.Definition)"}}
 $py=Find-Installed 'py.exe';if($py){try{$lines+='';$lines+='Python launcher inventory:';$lines+=@(& $py -0p 2>&1 | ForEach-Object {"$_"})}catch{$lines+='Python inventory failed; check launcher manually.'}}
 if($script:result){$lines+='';$lines+='Repository runtime indicators:';foreach($r in $script:result.Runtimes){$lines+="$($r.Runtime) : $($r.Version) [$($r.Basis)]"}}
 $envOutput.Text=$lines -join "`r`n"
})

# Configuration: never evaluate downloaded text. Use an independently approved local bootstrap.
$configPage=New-Object Windows.Forms.TabPage;$configPage.Text='Veracode configuration';$tabs.TabPages.Add($configPage)
$cfg=New-Object Windows.Forms.FlowLayoutPanel;$cfg.Dock='Fill';$cfg.FlowDirection='TopDown';$cfg.WrapContents=$false;$cfg.AutoScroll=$true;$cfg.Padding=New-Object Windows.Forms.Padding(8);$configPage.Controls.Add($cfg)
function CLabel($t){$l=New-Object Windows.Forms.Label;$l.Text=$t;$l.AutoSize=$true;$cfg.Controls.Add($l)}
function CBox($t){$b=New-Object Windows.Forms.TextBox;$b.Width=730;$b.Text=$t;$cfg.Controls.Add($b);$b}
function CButton($t){$b=New-Object Windows.Forms.Button;$b.Text=$t;$b.AutoSize=$true;$cfg.Controls.Add($b);$b}
CLabel 'Agent mode (local bootstrap must be approved and compatible with current execution policy)'
$mode=New-Object Windows.Forms.ComboBox;$mode.DropDownStyle='DropDownList';$mode.Width=400;[void]$mode.Items.Add('Approved local PowerShell bootstrap');[void]$mode.Items.Add('Native executable');$mode.SelectedIndex=0;$cfg.Controls.Add($mode)
CLabel 'Bootstrap file (.ps1): obtain from approved Veracode source and review before use.'
$bootBox=CBox '';$pickBoot=CButton 'Browse for approved bootstrap'
$pickBoot.Add_Click({$d=New-Object Windows.Forms.OpenFileDialog;$d.Filter='PowerShell scripts (*.ps1)|*.ps1';try{if($d.ShowDialog() -eq 'OK'){$bootBox.Text=$d.FileName}}finally{$d.Dispose()}})
CLabel 'Expected SHA-256 from independently approved copy (required unless signature is valid)'
$hashBox=CBox ''
$trust=New-Object Windows.Forms.CheckBox;$trust.Text='I verified the launcher source, integrity and departmental approval.';$trust.AutoSize=$true;$cfg.Controls.Add($trust)
CLabel 'Veracode SCA API token (explicit entry or restored configuration)'
$tokenBox=CBox '';$tokenBox.UseSystemPasswordChar=$true
$showToken=New-Object Windows.Forms.CheckBox;$showToken.Text='Show token';$showToken.AutoSize=$true;$cfg.Controls.Add($showToken);$showToken.Add_CheckedChanged({$tokenBox.UseSystemPasswordChar= !$showToken.Checked})
$clearToken=CButton 'Clear entered token';$clearToken.Add_Click({$tokenBox.Clear();$showToken.Checked=$false})
$validate=CButton 'Validate configuration (static checks only)'
$configStatus=New-Object Windows.Forms.Label;$configStatus.AutoSize=$true;$configStatus.MaximumSize=New-Object Drawing.Size(850,0);$cfg.Controls.Add($configStatus)
function Get-ScanToken {return $tokenBox.Text}
function Get-ApprovedLauncher {
 if(!$trust.Checked){throw 'Confirm departmental launcher approval first.'}
 if($mode.SelectedIndex -eq 1){return (TrustedExe $agentBox.Text.Trim())}
 $p=$bootBox.Text.Trim();if(![IO.Path]::IsPathRooted($p) -or [IO.Path]::GetExtension($p) -ne '.ps1' -or !(Test-Path -LiteralPath $p -PathType Leaf)){throw 'Select an approved local .ps1 bootstrap.'}
 $p=[IO.Path]::GetFullPath($p);if($script:scanRoot -and $p.StartsWith($script:scanRoot+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Repository-local launchers are prohibited.'}
 $sig=Get-AuthenticodeSignature -LiteralPath $p;$actual=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash;$expected=$hashBox.Text.Trim()
 if($expected -and ($expected -notmatch '^[a-fA-F0-9]{64}$' -or $actual -ne $expected)){throw 'Approved SHA-256 does not match.'}
 if($sig.Status -ne 'Valid' -and !$expected){throw 'A valid signature or independently approved SHA-256 is required.'}
 if((Get-ExecutionPolicy) -eq 'AllSigned' -and $sig.Status -ne 'Valid'){throw 'AllSigned requires a valid signature; hash approval does not override policy.'}
 return $p
}
$validate.Add_Click({try{if(!(Get-ScanToken)){throw 'Enter a token or select an existing token.'};$null=Get-ApprovedLauncher;$configStatus.Text='Static checks passed. Authentication, bootstrap compatibility and agent version remain unverified until execution.'}catch{$configStatus.Text=$_.Exception.Message}})

$scanPage=New-Object Windows.Forms.TabPage;$scanPage.Text='SCA execution';$tabs.TabPages.Add($scanPage)
$layout=New-Object Windows.Forms.TableLayoutPanel;$layout.Dock='Fill';$layout.ColumnCount=1;$layout.RowCount=10;$scanPage.Controls.Add($layout)
foreach($h in @(64,30,36,30,36,30,36,84,48)){[void]$layout.RowStyles.Add((New-Object Windows.Forms.RowStyle([Windows.Forms.SizeType]::Absolute,$h)))};[void]$layout.RowStyles.Add((New-Object Windows.Forms.RowStyle([Windows.Forms.SizeType]::Percent,100)))
function ScanLabel($text,$row){$l=New-Object Windows.Forms.Label;$l.Text=$text;$l.Dock='Fill';$layout.Controls.Add($l,0,$row)}
ScanLabel 'Full agent scan pilot. May execute untrusted dependency/build code. Use a disposable isolated VM and a trusted installed agent.' 0
ScanLabel 'Trusted srcclr.exe path (native mode only; leave blank for bootstrap)' 1
$agentBox=New-Object Windows.Forms.TextBox;$agentBox.Dock='Fill';$agentBox.Text=[string](Find-Installed 'srcclr.exe');$layout.Controls.Add($agentBox,0,2)
$layout.RowStyles[3].Height=0;$layout.RowStyles[4].Height=0
ScanLabel 'Python requirements file (optional; automatic uses default agent discovery)' 5
$scopeBox=New-Object Windows.Forms.ComboBox;$scopeBox.Dock='Fill';$scopeBox.DropDownStyle='DropDownList';[void]$scopeBox.Items.Add('Automatic repository discovery');$scopeBox.SelectedIndex=0;$scopeBox.Enabled=$false;$layout.Controls.Add($scopeBox,0,6)
$scanBar=New-Object Windows.Forms.FlowLayoutPanel;$scanBar.Dock='Fill';$layout.Controls.Add($scanBar,0,7)
$startScan=New-Object Windows.Forms.Button;$startScan.Text='Run Full SCA';$startScan.AutoSize=$true;$scanBar.Controls.Add($startScan)
$scanChoice=New-Object Windows.Forms.ComboBox;$scanChoice.DropDownStyle='DropDownList';$scanChoice.Width=285;[void]$scanChoice.Items.Add('Full SCA (preferred)');[void]$scanChoice.Items.Add('Quick SCA (reduced depth)');$scanChoice.SelectedIndex=0;$bar.Controls.Add($scanChoice)
$scanChoice.Add_SelectedIndexChanged({$startScan.Text=if($scanChoice.SelectedIndex -eq 1){'Run Quick SCA'}else{'Run Full SCA'}})
$cancelScan=New-Object Windows.Forms.Button;$cancelScan.Text='Cancel scan';$cancelScan.AutoSize=$true;$cancelScan.Enabled=$false;$scanBar.Controls.Add($cancelScan)
$scanStatus=New-Object Windows.Forms.Label;$scanStatus.Dock='Fill';$scanStatus.Text='Not performed';$layout.Controls.Add($scanStatus,0,8)
$scanOutput=New-Object Windows.Forms.TextBox;$scanOutput.Dock='Fill';$scanOutput.Multiline=$true;$scanOutput.ReadOnly=$true;$scanOutput.ScrollBars='Both';$scanOutput.WordWrap=$false;$layout.Controls.Add($scanOutput,0,9)
function TrustedExe($value){
 if(![IO.Path]::IsPathRooted($value) -or [IO.Path]::GetExtension($value) -ne '.exe' -or !(Test-Path -LiteralPath $value -PathType Leaf)){throw 'Select an absolute path to an installed .exe file.'}
 $p=[IO.Path]::GetFullPath($value);if($script:scanRoot -and $p.StartsWith($script:scanRoot+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Repository-local executables are not permitted.'};return $p
}
# Structured results are derived from the complete log, not the live tail.
function Parse-SCA($out,$err,$code,$cancelled){
 $metrics=@();$issues=@();$collectors=@();$warnings=@();$url='';$id=''
 foreach($line in ($out -split '\r?\n')){
  if($line -match '^\s*(Total Libraries|Direct Libraries|Transitive Libraries|Vulnerable Libraries|Third Party Code|With Vulnerable Methods|Critical Risk Vulnerabilities|High Risk Vulnerabilities|Medium Risk Vulnerabilities|Low Risk Vulnerabilities|Unique Library Licenses|Unique Libraries .+?|Analysis time|Scan engine|Package Manager\(s\))\s{2,}(.+?)\s*$'){$metrics+=[pscustomobject]@{Metric=$Matches[1];Value=$Matches[2]}}
  if($line -match '^\s*Scan ID\s{2,}([a-fA-F0-9-]+)'){$id=$Matches[1]}
  if($line -match '^\s*Full Report Details\s+(https://sca\.analysiscenter\.veracode\.com/[^\s]+)\s*$'){$url=$Matches[1]}
  if($line -match '^\s*(\d+)\s{2,}(Vulnerability|Outdated Library)\s{2,}([\d.]+)\s{2,}(.+?)\s{2,}(.+?)\s*$'){$issues+=[pscustomobject]@{IssueID=$Matches[1];Type=$Matches[2];Severity=$Matches[3];Description=$Matches[4];Component=$Matches[5]}}
  if($line -match '(?i)Running the (.+?) scanner'){$collectors+=[pscustomobject]@{Collector=$Matches[1];Status='Invoked; coverage unverified'}}
  if($line -notmatch '^\s*(CVE-\d+-\d+|\d+\s{2,}(Vulnerability|Outdated Library)|\{)' -and $line -match '(?i)\bWARN\b|\bERROR\b|falling back|collector.*failed'){$warnings+=[pscustomobject]@{Message=$line}}
 }
 if($out -match '(?i)Attempt to invoke npm failed; falling back to lockfile'){foreach($c in $collectors){if($c.Collector -eq 'NPM'){$c.Status='Lockfile fallback; coverage unverified'}}}
 $cleanErr=Remove-ProgressXml $err
 if($cleanErr.Trim()){$warnings+=[pscustomobject]@{Message='Non-progress stderr present; inspect diagnostic log.'}}
 $received=($id -and $out -match '(?m)^Processing results complete\s*$')
 $state='Failed or incomplete; inspect logs'
 if($cancelled){$state='Cancelled; verify child processes stopped'}elseif($received){if($null -eq $code){$state='Results received - exit unverified'}elseif($code -ne 0){$state='Results received - nonzero exit; investigate'}elseif($warnings.Count){$state='Completed with warnings'}else{$state='Completed; coverage unverified'}}elseif($code -eq 0){$state='Exit successful; report not confirmed'}
 [pscustomobject]@{Status=$state;Metrics=$metrics;Issues=$issues;Collectors=$collectors;Warnings=$warnings;Url=$url;ScanID=$id;Received=[bool]$received}
}
function Remove-ProgressXml($text){
 # Suppress only XML documents containing exclusively progress objects; retain other streams.
 if($text -match '^#< CLIXML\s*([\s\S]+)$'){try{$xml=[xml]$Matches[1];$nodes=@($xml.DocumentElement.ChildNodes|Where-Object {$_.NodeType -eq 'Element'});if($nodes.Count -and !@($nodes|Where-Object {$_.GetAttribute('S') -ne 'progress'}).Count){return ''}}catch{}}
 return [string]$text
}
$resultsPage=New-Object Windows.Forms.TabPage;$resultsPage.Text='Scan results';$tabs.TabPages.Add($resultsPage)
$resultBar=New-Object Windows.Forms.FlowLayoutPanel;$resultBar.Dock='Top';$resultBar.Height=48
$openReport=New-Object Windows.Forms.Button;$openReport.Text='Open Veracode report';$openReport.AutoSize=$true;$openReport.Enabled=$false;$resultBar.Controls.Add($openReport)
$resultStatus=New-Object Windows.Forms.Label;$resultStatus.Dock='Top';$resultStatus.Height=56;$resultStatus.Text='No scan results yet.'
$resultTabs=New-Object Windows.Forms.TabControl;$resultTabs.Dock='Fill';$resultsPage.Controls.Add($resultTabs);$resultsPage.Controls.Add($resultStatus);$resultsPage.Controls.Add($resultBar)
foreach($name in @('SCA summary','SCA vulnerabilities','SCA outdated libraries','SCA collectors','SCA warnings')){
 $page=New-Object Windows.Forms.TabPage;$page.Text=$name;$resultTabs.TabPages.Add($page);$g=New-Object Windows.Forms.DataGridView;$g.Dock='Fill';$g.ReadOnly=$true;$g.AllowUserToAddRows=$false;$g.AutoSizeColumnsMode='Fill';$g.DefaultCellStyle.WrapMode='True';$g.AutoSizeRowsMode='AllCells';$page.Controls.Add($g);$grids[$name]=$g
}
$openReport.Add_Click({if($script:reportUrl -match '^https://sca\.analysiscenter\.veracode\.com/[^\s]+$'){Start-Process $script:reportUrl}})
$debugBox=New-Object Windows.Forms.CheckBox;$debugBox.Text='Debug';$debugBox.AutoSize=$true;$scanBar.Controls.Add($debugBox)
$activity=New-Object Windows.Forms.Panel;$activity.Size=New-Object Drawing.Size(140,18);$activity.Visible=$false;$scanBar.Controls.Add($activity)
function Read-ScanLog($path,$tail){if(!(Test-Path -LiteralPath $path)){return ''};$fs=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite);try{if($tail){[void]$fs.Seek([Math]::Max(0,$fs.Length-65536),[IO.SeekOrigin]::Begin)};$reader=New-Object IO.StreamReader($fs);return $reader.ReadToEnd()}finally{$fs.Dispose()}}
# Graphical spinner: independent UI timer, no external image or executable.
$spinner=New-Object Windows.Forms.Panel;$spinner.Size=New-Object Drawing.Size(26,26);$spinner.Margin=New-Object Windows.Forms.Padding(4,4,2,4);$spinner.Visible=$false;$scanBar.Controls.Add($spinner)
$script:spinnerAngle=0
$paintSpinner={param($sender,$e)
 $e.Graphics.SmoothingMode=[Drawing.Drawing2D.SmoothingMode]::AntiAlias
 $diameter=[Math]::Max(1,[Math]::Min($sender.ClientSize.Width,$sender.ClientSize.Height)-8)
 $rect=New-Object Drawing.RectangleF(4,4,$diameter,$diameter)
 $track=New-Object Drawing.Pen([Drawing.SystemColors]::ControlDark,3)
 $arc=New-Object Drawing.Pen([Drawing.Color]::FromArgb(35,112,190),3)
 try{$e.Graphics.DrawEllipse($track,$rect);$e.Graphics.DrawArc($arc,$rect,[single]$script:spinnerAngle,[single]100)}finally{$track.Dispose();$arc.Dispose()}
}
$spinner.Add_Paint($paintSpinner);$discoverySpinner.Add_Paint($paintSpinner)
# Shared indeterminate activity bar; no native marquee or percentage semantics.
$script:barPhase=0
$paintActivityBar={param($sender,$e)
 $w=$sender.ClientSize.Width;$h=$sender.ClientSize.Height
 if($w -lt 4 -or $h -lt 4){return}
 $track=New-Object Drawing.SolidBrush([Drawing.SystemColors]::ControlLight)
 $segment=New-Object Drawing.SolidBrush([Drawing.Color]::FromArgb(35,112,190))
 try{
  $e.Graphics.FillRectangle($track,1,1,($w-2),($h-2))
  $length=[Math]::Max(1,[int](($w-2)*0.30))
  $x=[int](($w-2+$length)*$script:barPhase/100.0)-$length+1
  $left=[Math]::Max(1,$x);$right=[Math]::Min($w-1,$x+$length)
  if($right -gt $left){$e.Graphics.FillRectangle($segment,$left,2,($right-$left),($h-4))}
  $e.Graphics.DrawRectangle([Drawing.SystemPens]::ControlDark,0,0,($w-1),($h-1))
 }finally{$track.Dispose();$segment.Dispose()}
}
$activity.Add_Paint($paintActivityBar);$discoveryProgress.Add_Paint($paintActivityBar)
function Update-ActivityFrame($icon,$bar){
 $script:spinnerAngle=($script:spinnerAngle+30)%360
 $script:barPhase=($script:barPhase+5)%100
 $icon.Invalidate();$bar.Invalidate()
}

$spinnerTimer=New-Object Windows.Forms.Timer;$spinnerTimer.Interval=80
$spinnerTimer.Add_Tick({Update-ActivityFrame $spinner $activity})

$script:busyOperation=$false
$script:progressState=[hashtable]::Synchronized(@{Stage=''})
$discoveryTimer=New-Object Windows.Forms.Timer;$discoveryTimer.Interval=80
$discoveryTimer.Add_Tick({
 Update-ActivityFrame $discoverySpinner $discoveryProgress
 $elapsed=(Get-Date)-$script:discoveryStarted
 $status.Text=$script:progressState.Stage+' | '+$elapsed.ToString('hh\:mm\:ss')
})
function Start-DiscoveryActivity($stage){
 $script:busyOperation=$true;$script:discoveryStarted=Get-Date;$script:progressState.Stage=$stage
 $script:lockedControls=@($source,$ref,$browse,$run,$save,$scanChoice,$configPage,$githubPage,$startScan,$readyButton,$researchButton,$intelResearch,$intelRefresh,$logButton,$openReport,$scopeBox,$debugBox,$readyScope,$agentBox)
 $script:lockedStates=@($script:lockedControls|ForEach-Object {$_.Enabled})
 foreach($control in $script:lockedControls){$control.Enabled=$false}
 $discoverySpinner.Visible=$true;$discoveryProgress.Visible=$true;$script:barPhase=25;$script:spinnerAngle=0;$discoveryProgress.Invalidate();$discoveryTimer.Start()
}
function Stop-DiscoveryActivity {
 $discoveryTimer.Stop();$discoverySpinner.Visible=$false;$discoveryProgress.Visible=$false
 for($i=0;$i -lt $script:lockedControls.Count;$i++){$script:lockedControls[$i].Enabled=$script:lockedStates[$i]}
 $elapsed=(Get-Date)-$script:discoveryStarted
 if($script:result -and $scanChoice.SelectedIndex -eq 0){$status.Text=if($readyNote.Text -like 'Assessment failed:*'){'Readiness assessment failed.'}else{'Review Full SCA readiness.'}}
 $status.Text+=' | '+$elapsed.ToString('hh\:mm\:ss')
 $script:busyOperation=$false;$intelRefresh.Enabled=($null -ne $script:result);$run.Enabled=$true;$browse.Enabled=$true;$save.Enabled=($null -ne $script:result)
 $readyButton.Enabled=($scanChoice.SelectedIndex -eq 0 -and $null -ne $script:result);$scopeBox.Enabled=($scanChoice.SelectedIndex -eq 0 -and $scopeBox.Items.Count -gt 1)
 $researchButton.Enabled=($null -ne $script:result -and @($script:sections['Known malicious intelligence']|Where-Object {$_.Source -eq 'Public incident search (web)' -and $_.Status -eq 'Manual research suggested'}).Count -gt 0)
 $logButton.Enabled=([bool]$script:logFolder);$openReport.Enabled=([bool]$script:reportUrl);Update-ManualIncidentResearchButton
}
function Invoke-DiscoveryWorker($inputPath,$revision,$refreshRoot=$null,$refreshCommit=$null,$refreshResult=$null){
 $ps=[PowerShell]::Create()
 try{
  $defs=@'
function New-IntelRow($sourceName,$subject,$state,$id='',$detail='',$link='',$metadata=$null){
 [pscustomobject]@{Authentication=$(if($sourceName -in @('GitHub repository advisories','GitHub global malware','Public incident search (GitHub)')){$githubState['LastMode']}else{'Not applicable'});Source=$sourceName;Subject=$subject;Status=$state;Advisory=$id;Detail=$detail;Reference=$link;Severity=[string]$metadata.severity;CVE=[string]$metadata.cve_id;CVSS=[string]$metadata.cvss.score;Published=[string]$metadata.published_at;Updated=[string]$metadata.updated_at;AffectedVersions=(@($metadata.vulnerabilities|ForEach-Object { $_.vulnerable_version_range }) -join '; ');CheckedUTC=[DateTime]::UtcNow.ToString('o')}
}
function Get-GitHubFailure($record){
 $m=$record.Exception.Message
 if($m -like 'GitHub API:*'){return $m}
 return 'GitHub API: request failed; connectivity or service error. No malware conclusion.'
}
function Update-GitHubBudget($headers,$mode,$resource){
 if(!$headers){return}
 $r=[string]$headers['x-ratelimit-resource'];if($r -in @('core','search')){$resource=$r}
 if($resource -notin @('core','search')){return}
 if([string]$headers['x-ratelimit-limit'] -match '^\d+$' -and [string]$headers['x-ratelimit-remaining'] -match '^\d+$' -and [string]$headers['x-ratelimit-reset'] -match '^\d+$'){
  $githubState["$mode/$resource"]=@{Limit=[int]$headers['x-ratelimit-limit'];Remaining=[int]$headers['x-ratelimit-remaining'];Reset=[long]$headers['x-ratelimit-reset']}
 }
}
function Invoke-IntelRequest($uri,$body=$null,[switch]$Anonymous){
 $argsMap=@{Uri=$uri;TimeoutSec=15;ErrorAction='Stop';MaximumRedirection=0;Headers=@{'User-Agent'='ISO-Assessment/2.33.17';Accept='application/json'}}
 if($null -ne $body){$argsMap.Method='Post';$argsMap.ContentType='application/json';$argsMap.Body=($body|ConvertTo-Json -Depth 12 -Compress)}
 $u=[uri]$uri
 if($u.Scheme -ne 'https' -or $u.Host -ne 'api.github.com' -or !$u.IsDefaultPort -or $u.UserInfo){return Invoke-RestMethod @argsMap}
 $mode=if($githubToken -and !$Anonymous){'Authenticated'}else{'Unauthenticated'}
 $githubState['LastMode']=$mode
 $resource=if($u.AbsolutePath.StartsWith('/search/')){'search'}elseif($u.AbsolutePath -eq '/rate_limit'){'status'}else{'core'}
 $key="$mode/$resource";$now=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
 $budget=$githubState[$key];$block=$githubState["$mode/block"]
 if($block -and $block.Until -gt $now){throw $block.Message}
 if($budget -and $budget.Remaining -eq 0 -and $budget.Reset -gt $now){throw ('GitHub API: '+$mode+' '+$resource+' allowance exhausted ('+$budget.Limit+' requests). Resets '+[DateTimeOffset]::FromUnixTimeSeconds($budget.Reset).ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss zzz')+' / '+[DateTimeOffset]::FromUnixTimeSeconds($budget.Reset).ToString('u')+'.')}
 if($mode -eq 'Authenticated'){$argsMap.Headers.Authorization='Bearer '+$githubToken}
 $argsMap.Headers.Accept='application/vnd.github+json';$argsMap.Headers['X-GitHub-Api-Version']='2022-11-28'
 $githubState["$mode/count"]=[int]$githubState["$mode/count"]+1
 try{
  $response=Invoke-WebRequest @argsMap -UseBasicParsing
  Update-GitHubBudget $response.Headers $mode $resource
  $data=ConvertFrom-Json -InputObject $response.Content
  if($resource -eq 'status'){foreach($r in @('core','search')){$b=$data.resources.$r;if($b){$githubState["$mode/$r"]=@{Limit=[int]$b.limit;Remaining=[int]$b.remaining;Reset=[long]$b.reset}}}}
  return $data
 }catch{
  $resp=$_.Exception.Response;$code=0;$headers=$null
  if($resp){$code=[int]$resp.StatusCode;$headers=$resp.Headers;Update-GitHubBudget $headers $mode $resource}
  $budget=$githubState[$key];$message='GitHub API: request failed; connectivity or service error.'
  if($code -eq 401){$message='GitHub API: authentication rejected; correct or clear the PAT.'}
  elseif($code -in @(403,429)){
   if($headers -and [string]$headers['x-ratelimit-remaining'] -eq '0' -and $budget){$message='GitHub API: '+$mode+' '+$resource+' allowance exhausted ('+$budget.Limit+' requests). Resets '+[DateTimeOffset]::FromUnixTimeSeconds($budget.Reset).ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss zzz')+' / '+[DateTimeOffset]::FromUnixTimeSeconds($budget.Reset).ToString('u')+'.'}
   elseif($code -eq 429 -or ($headers -and $headers['Retry-After']) -or $_.ErrorDetails.Message -match 'secondary rate limit|abuse detection'){
    $wait=60;$exact=$false;if($headers -and [string]$headers['Retry-After'] -match '^\d+$'){$wait=[Math]::Max(1,[int]$headers['Retry-After']);$exact=$true}
    $message='GitHub API: secondary rate limit. '+$(if($exact){"Retry after $wait seconds."}else{'Exact recovery unknown; wait at least 60 seconds.'})
    $githubState["$mode/block"]=@{Until=$now+$wait;Message=$message}
   }else{$message='GitHub API: access denied (HTTP 403); verify permissions.'}
  }elseif($code -eq 422){$message='GitHub API: HTTP 422; search validation failed or repository is inaccessible. Check query and permissions; not evidence of rate limit exhaustion.'
   try{$err=ConvertFrom-Json -InputObject $_.ErrorDetails.Message -ErrorAction Stop;$safe=@($err.message; $err.errors | ForEach-Object {if($_){@($_.resource,$_.field,$_.code,$_.message) -join ' '}}) -join ' ';if($githubToken){$safe=$safe.Replace($githubToken,'[REDACTED]')};if($safe){$message+=' '+$safe.Substring(0,[Math]::Min(500,$safe.Length))}}catch{}
  }elseif($code){$message="GitHub API: HTTP $code; check endpoint or service availability."}
  $githubState['LastError']=$message
  throw $message
 }
}
function Get-OSVIntel($query,$subject){
 try{
  $response=Invoke-IntelRequest 'https://api.osv.dev/v1/query' $query
  if($null -eq $response){throw 'Empty response'}
  $hits=@($response.vulns|Where-Object {$_ -and !$_.withdrawn -and ($_.id -like 'MAL-*' -or @($_.aliases|Where-Object {$_ -like 'MAL-*'}).Count)})
  if(!$hits.Count){New-IntelRow 'OSV / OpenSSF' $subject 'No known match' '' 'No active MAL advisory returned for this identifier; coverage limited.';return}
  foreach($hit in $hits){New-IntelRow 'OSV / OpenSSF' $subject 'Reported malicious match' $hit.id 'Exact query returned a malware advisory; validate source and affected version.' ('https://osv.dev/vulnerability/'+$hit.id)}
 }catch{New-IntelRow 'OSV / OpenSSF' $subject 'Unable to verify' '' 'Request failed or response unavailable.'}
}
function Get-GlobalMalwareIntel($ecosystem,$name,$version=''){
 $subject=if($version){"${ecosystem}:${name}@$version"}else{$name}
 $affects=if($version){"$name@$version"}else{$name}
 $uri='https://api.github.com/advisories?type=malware&is_withdrawn=false&per_page=100&affects='+[uri]::EscapeDataString($affects)
 if($ecosystem){$uri+='&ecosystem='+[uri]::EscapeDataString($ecosystem)}
 try{
  $rows=@(Invoke-IntelRequest $uri | Where-Object {$_})
  if(!$rows.Count){New-IntelRow 'GitHub global malware' $subject 'No known match' '' 'No active package advisory returned; repository names are not reliable package identities.'}
  foreach($a in $rows){if(!$a.withdrawn_at){New-IntelRow 'GitHub global malware' $subject 'Potential match' $a.ghsa_id ('Verify package identity, affected version and original incident. '+[string]$a.summary) $a.html_url $a}}
  if($rows.Count -ge 100){New-IntelRow 'GitHub global malware' $subject 'Unable to verify' '' 'First page only; additional results may exist.'}
 }catch{New-IntelRow 'GitHub global malware' $subject 'Unable to verify' '' (Get-GitHubFailure $_)}
}
function Get-PublicIncidentIntel($owner,$repo,$revision,$commit){
 $identity="$owner/$repo"
 # Explicit type qualifiers are required for fine-grained PAT searches.
 $seen=@{}
 foreach($kind in @('issue','pull-request')){
 foreach($term in @('malware','compromised','"supply chain"')){
  $q="repo:$identity is:$kind in:title,body $term"
  try{
   $searchUri='https://api.github.com/search/issues?per_page=20&q='+[uri]::EscapeDataString($q)
   $r=Invoke-IntelRequest $searchUri
   if($null -eq $r.total_count){throw 'Unexpected response'}
   foreach($item in @($r.items|Where-Object {$_})){ $leadKey=[string]$item.html_url;if(!$leadKey){$leadKey=[string]$item.id};if($leadKey -and $seen.ContainsKey($leadKey)){continue};if($leadKey){$seen[$leadKey]=$true};New-IntelRow 'Public incident search (GitHub)' $identity 'Potential match' '' ("Unverified public $kind (search: $term); confirm incident and revision: "+[string]$item.title) $item.html_url}
   if(!$r.total_count -and !$r.incomplete_results){New-IntelRow 'Public incident search (GitHub)' $identity 'No known match' '' ("No indexed $kind for $term; not a comprehensive incident search.")}
   if($r.incomplete_results -or $r.total_count -gt 20){New-IntelRow 'Public incident search (GitHub)' $identity 'Unable to verify' '' ("Search incomplete or capped at 20 results for $kind / $term.")}
  }catch{New-IntelRow 'Public incident search (GitHub)' $identity 'Unable to verify' '' ("Search $kind / ${term}: "+(Get-GitHubFailure $_))}
 }
 }
 $query='"'+$identity+'" (malware OR compromised OR "supply chain attack")'
 New-IntelRow 'Public incident search (web)' $identity 'Manual research suggested' '' "Review original maintainer, CISA and researcher disclosures; revision: $revision; commit: $commit. Web search not executed automatically." ('https://www.google.com/search?q='+([uri]::EscapeDataString($query).Replace('(','%28').Replace(')','%29')))
}
function Get-RepositoryIntel($url,$revision,$commit){
 $subject="$url | $revision | $commit"
 if($url -notmatch '^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/?$'){New-IntelRow 'Repository identity' 'Local folder' 'Unable to verify' '' 'Remote origin not verified; no repository identifier sent.';return}
 $owner=$Matches[1];$repo=$Matches[2] -replace '\.git$',''
 New-IntelRow 'Repository identity' $subject 'Revision resolved' '' 'Git checkout HEAD; not proof of publisher trust or artifact integrity.'
 try{
  $advisories=@(Invoke-IntelRequest "https://api.github.com/repos/$owner/$repo/security-advisories?per_page=100" | Where-Object {$_})
  if(!$advisories.Count){New-IntelRow 'GitHub repository advisories' "$owner/$repo" 'No known match' '' 'No public repository advisory returned; not a malware clearance.'}
  foreach($a in $advisories){New-IntelRow 'GitHub repository advisories' "$owner/$repo" 'Potential match' $a.ghsa_id ('Repository advisory; manually verify incident type and affected revision. '+[string]$a.summary) $a.html_url $a}
  if($advisories.Count -ge 100){New-IntelRow 'GitHub repository advisories' "$owner/$repo" 'Unable to verify' '' 'Only first 100 advisories checked.'}
 }catch{New-IntelRow 'GitHub repository advisories' "$owner/$repo" 'Unable to verify' '' (Get-GitHubFailure $_)}
 Get-GlobalMalwareIntel '' "$owner/$repo"
 Get-GlobalMalwareIntel '' $repo
 Get-PublicIncidentIntel $owner $repo $revision $commit
 if($commit -match '^[a-fA-F0-9]{40}$'){Get-OSVIntel @{commit=$commit} $commit}else{New-IntelRow 'OSV commit' $subject 'Unable to verify' '' 'No supported commit SHA.'}
}
function Get-StaticIntel($root,$result){
 $seen=@{};$limit=100;$skipped=0
 foreach($row in @($result.Rows|Where-Object {$_.Path -match '(^|[\\/])(requirements[^\\/]*\.txt|package-lock\.json|npm-shrinkwrap\.json)$'}|Sort-Object Path -Unique)){
  try{
   $path=Join-Path $root $row.Path;$file=Get-Item -LiteralPath $path
   if($file.Length -gt 2097152 -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)){ $skipped++;continue }
   $candidates=@()
   if($file.Name -like 'requirements*.txt'){
    foreach($line in Get-Content -LiteralPath $path){if($line -match '^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)\s*==\s*([0-9][A-Za-z0-9.+!_-]*)\s*(?:#.*)?$'){$candidates+=@([pscustomobject]@{Ecosystem='PyPI';Name=$Matches[1];Version=$Matches[2]})}elseif($line.Trim() -and !$line.Trim().StartsWith('#')){$skipped++}}
   }else{
    $lock=Get-Content -LiteralPath $path -Raw|ConvertFrom-Json
    if(!$lock.packages){$skipped++;continue}
    foreach($p in $lock.packages.PSObject.Properties){if($p.Name -match '(?:^|/)node_modules/((?:@[^/]+/)?[^/]+)$'){$name=$Matches[1];$v=[string]$p.Value.version;if(!$p.Value.link -and $v -match '^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.+-]+)?$' -and $name -match '^(?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+$'){$candidates+=@([pscustomobject]@{Ecosystem='npm';Name=$name;Version=$v})}else{$skipped++}}}
   }
   foreach($c in $candidates){$key="$($c.Ecosystem)|$($c.Name)|$($c.Version)";if(!$seen.ContainsKey($key)){$seen[$key]=$c}}
  }catch{$skipped++}
 }
 $items=@($seen.Values|Sort-Object Ecosystem,Name,Version);$selected=@($items|Select-Object -First $limit)
 # Batch endpoint returns IDs only; MAL records require manual detail verification.
 for($i=0;$i -lt $selected.Count;$i+=50){
  $batch=@($selected|Select-Object -Skip $i -First 50);$queries=@($batch|ForEach-Object {@{package=@{ecosystem=$_.Ecosystem;name=$_.Name};version=$_.Version}})
  try{
   $response=Invoke-IntelRequest 'https://api.osv.dev/v1/querybatch' @{queries=$queries}
   if(@($response.results).Count -ne $batch.Count){throw 'Unexpected response count'}
   for($j=0;$j -lt $batch.Count;$j++){
    $c=$batch[$j];$subject="$($c.Ecosystem):$($c.Name)@$($c.Version)";$hits=@($response.results[$j].vulns|Where-Object {$_.id -like 'MAL-*'})
    if(!$hits.Count){New-IntelRow 'OSV / OpenSSF' $subject 'No known match' '' 'No MAL ID returned; declared or locked version only.'}
    foreach($hit in $hits){New-IntelRow 'OSV / OpenSSF' $subject 'Potential match' $hit.id 'MAL ID returned; verify active/withdrawn status and affected version before proceeding.' ('https://osv.dev/vulnerability/'+$hit.id)}
   }
  }catch{foreach($c in $batch){New-IntelRow 'OSV / OpenSSF' "$($c.Ecosystem):$($c.Name)@$($c.Version)" 'Unable to verify' '' 'Batch request failed or response incomplete.'}}
 }
 foreach($group in @($selected|Group-Object Ecosystem)){
  $eco=if($group.Name -eq 'PyPI'){'pip'}else{'npm'}
  $entries=@($group.Group)
  for($k=0;$k -lt $entries.Count;$k+=10){
   $chunk=@($entries|Select-Object -Skip $k -First 10)
   $affects=($chunk|ForEach-Object {[uri]::EscapeDataString("$($_.Name)@$($_.Version)")}) -join ','
   $subject=($chunk|ForEach-Object {"$($_.Name)@$($_.Version)"}) -join '; '
   try{
    $rows=@(Invoke-IntelRequest ('https://api.github.com/advisories?type=malware&is_withdrawn=false&per_page=100&ecosystem='+$eco+'&affects='+$affects)|Where-Object {$_})
    if(!$rows.Count){New-IntelRow 'GitHub global malware' $subject 'No known match' '' 'No active malware advisory returned for this package-version batch.'}
    foreach($a in $rows){if(!$a.withdrawn_at){New-IntelRow 'GitHub global malware' $subject 'Potential match' $a.ghsa_id ('Verify affected package and version: '+[string]$a.summary) $a.html_url $a}}
    if($rows.Count -ge 100){New-IntelRow 'GitHub global malware' $subject 'Unable to verify' '' 'First page only; additional results may exist.'}
   }catch{New-IntelRow 'GitHub global malware' $subject 'Unable to verify' '' (Get-GitHubFailure $_)}
  }
 }
 New-IntelRow 'Coverage' 'Static dependencies' 'Partial coverage' '' "Checked candidates: $($selected.Count) of $($items.Count); skipped entries/files: $skipped. Only exact requirements pins and npm v2/v3 lock entries supported. Other ecosystems, ranges, assets and unresolved dependencies not assessed."
}
function Discover($root) {
 $rows = New-Object 'System.Collections.Generic.List[object]'
 $rules = @(
 @('^requirements.*\.txt$|^setup\.(py|cfg)$','Python / pip','Full SCA'),
 @('^pyproject\.toml$','Python project','Inspect build backend and lock file'),
 @('^poetry\.lock$|^Pipfile\.lock$','Python lock file','Evaluate Quick SCA'),
 @('^Pipfile$','Pipenv','Resolve or inspect lock file'),
 @('^package\.json$','JavaScript / npm ecosystem','Full SCA or supported lock-file Quick SCA'),
 @('^(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml)$','JavaScript lock file','Verify Quick SCA support for lock format'),
 @('\.(csproj|fsproj|vbproj)$|^packages\.config$','NuGet','Full SCA or supported artifact/lock scan'),
 @('^packages\.lock\.json$|^project\.assets\.json$','NuGet resolved inventory','Evaluate Quick SCA'),
 @('^pom\.xml$','Maven','Full SCA; compilation only if needed'),
 @('^build\.gradle(\.kts)?$','Gradle','Full SCA'),
 @('^go\.(mod|sum)$','Go modules','Evaluate supported Go collector'),
 @('^Cargo\.(toml|lock)$','Cargo','Verify collector support'),
 @('^composer\.(json|lock)$','Composer','Verify collector support'),
 @('^Gemfile(\.lock)?$','Bundler','Verify collector support'),
 @('^Dockerfile.*$|^Containerfile.*$|^.*compose.*\.ya?ml$','Container configuration','Assess actual container image and OS packages'),
 @('\.(dll|exe|jar|war|so|dylib|whl|nupkg|a|lib|zip|tgz|gz)$','Binary or archive','Artifact SCA where supported; integrity review'),
 @('\.(pt|pth|onnx|safetensors|pkl|gguf)$','Model or serialized artifact','Model provenance, licensing and safe loading review'),
 @('^\.gitmodules$','Git submodule','Review external repository separately'),
 @('\.(ps1|sh|bat|cmd|psd1)$','Script or module','Review downloads, execution and external modules'),
 @('^\.ruby-version$|^\.python-version$|^\.nvmrc$|^\.node-version$|^global\.json$|^\.tool-versions$|^runtime\.txt$','Runtime configuration','Validate required runtime'),
 @('^LICENSE.*$|^COPYING.*$|^NOTICE.*$','License evidence','Review license obligations')
 )
 $runtime=New-Object 'System.Collections.Generic.List[object]'; $commands=New-Object 'System.Collections.Generic.List[object]'; $licenses=New-Object 'System.Collections.Generic.List[object]'; $langs=@{}; $stack=New-Object 'System.Collections.Generic.Stack[string]'; $stack.Push($root); $count=0; $warnings=@()
 while($stack.Count -gt 0){
  $dir=$stack.Pop()
  try {$items=Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop} catch {$warnings += "Unreadable directory: $dir"; continue}
  foreach($f in $items){
   if($f.Attributes -band [IO.FileAttributes]::ReparsePoint){$warnings += "Skipped link: $($f.FullName)";continue}
   if($f.PSIsContainer){if($f.Name -ne '.git'){$stack.Push($f.FullName)};continue}
   $count++; $rel=$f.FullName.Substring($root.Length).TrimStart([char[]]@('\','/'))
   $ext=$f.Extension.ToLowerInvariant(); if($ext -in @('.py','.js','.jsx','.ts','.tsx','.cs','.java','.kt','.go','.rs','.php','.rb','.ps1','.sh','.c','.cpp','.h','.swift','.vb')){if(!$langs.ContainsKey($ext)){$langs[$ext]=0};$langs[$ext]++}
   if($count % 100 -eq 0){$progressState.Stage="Identifying dependency files: $count files inspected..."}
   $interesting=$f.Name -match '^(Dockerfile|Containerfile|package\.json$|pyproject\.toml$|setup\.(py|cfg)$|\.python-version$|\.nvmrc$|\.node-version$|global\.json$|\.tool-versions$|runtime\.txt$|LICENSE|COPYING|NOTICE|pom\.xml$|build\.gradle|.*compose.*\.ya?ml$)' -or $ext -in @('.ps1','.sh','.cmd','.bat','.psd1','.csproj','.fsproj','.vbproj')
   if($interesting){
    if($f.Length -gt 1048576){$warnings += "Content inspection skipped (over 1 MiB): $rel"}
    else{try{
     $content=Get-Content -LiteralPath $f.FullName -Raw -ErrorAction Stop
     if($null -eq $content){$content=''}
     $lineNo=0
     foreach($line in ($content -split '\r?\n')){
      $lineNo++
      if($line -match '^\s*FROM\s+(?:--platform=\S+\s+)?(?:[\w.-]+/)*(python|node|openjdk|eclipse-temurin|golang|rust|mcr\.microsoft\.com/dotnet/sdk):([^\s@]+)'){
       $runtime.Add([pscustomobject]@{Runtime=$Matches[1];Version=$Matches[2];Basis='Container image tag (inferred)';Path=$rel;Line=$lineNo})
      }
      if($line -match '^\s*(requires-python|python_requires|python)\s*=\s*["'']([^"'']+)'){
       $runtime.Add([pscustomobject]@{Runtime='Python';Version=$Matches[2];Basis='Declared setting; verify scope';Path=$rel;Line=$lineNo})
      }
      if($line -match '<TargetFrameworks?>([^<]+)' -or $line -match '<java.version>([^<]+)'){
       $runtime.Add([pscustomobject]@{Runtime='Build target';Version=$Matches[1];Basis='Declared project target';Path=$rel;Line=$lineNo})
      }
      if($line -match '(?i)\b(pip3?\s+install|npm\s+(?:ci|install)|yarn\s+install|pnpm\s+install|apt(?:-get)?\s+install|apk\s+add|dnf\s+install|yum\s+install|curl|wget|Invoke-WebRequest|Invoke-RestMethod|Install-Module|dotnet\s+restore|git\s+clone)\b'){
       $commands.Add([pscustomobject]@{Path=$rel;Line=$lineNo;Indicator=$Matches[1];Review='Inspect command and continuation lines; verify provenance and scan coverage'})
      }
     }
     if($f.Name -eq 'package.json'){try{$j=ConvertFrom-Json -InputObject $content;foreach($key in @('node','npm','yarn','pnpm')){if($j.engines -and $j.engines.$key){$runtime.Add([pscustomobject]@{Runtime=$key;Version=[string]$j.engines.$key;Basis='Declared engines requirement';Path=$rel;Line=''})}}}catch{$warnings += "Invalid package.json: $rel"}}
     if($f.Name -in @('.python-version','.nvmrc','.node-version','runtime.txt','.tool-versions','global.json')){$runtime.Add([pscustomobject]@{Runtime=$f.Name;Version=($content.Trim() | Select-Object -First 1);Basis='Runtime configuration; verify scope';Path=$rel;Line=''})}
     if($f.Name -match '^(LICENSE|COPYING|NOTICE)'){
      $id='Unknown / manual review';$flag='Confirm scope and obligations'
      if($content -match '(?i)Attribution.NonCommercial.ShareAlike|CC BY-NC-SA|creativecommons.org/licenses/by-nc-sa'){$id='Possible CC BY-NC-SA';$flag='Review noncommercial and share-alike terms'}
      elseif($content -match 'GNU AFFERO GENERAL PUBLIC LICENSE'){$id='Possible AGPL';$flag='Review network copyleft obligations'}
      elseif($content -match 'GNU GENERAL PUBLIC LICENSE'){$id='Possible GPL';$flag='Review copyleft obligations'}
      elseif($content -match 'Apache License\s+Version 2\.0'){$id='Possible Apache-2.0'}
      elseif($content -match 'Permission is hereby granted, free of charge'){$id='Possible MIT'}
      $licenses.Add([pscustomobject]@{Path=$rel;Candidate=$id;Review=$flag})
     }
    }catch{$warnings += "Content inspection failed: $rel"}}
   }
   foreach($r in $rules){if($f.Name -match $r[0]){
    $hint=''; if($f.Length -le 262144 -and ($r[1] -in @('Container configuration','Runtime configuration','Python project','JavaScript / npm ecosystem','NuGet','Maven','Gradle'))){
     try {$lines=Get-Content -LiteralPath $f.FullName -TotalCount 500; $hint=($lines | Where-Object {$_ -match '^\s*FROM\s|requires-python|python_requires|TargetFramework|"engines"|"node"\s*:|java.version|sourceCompatibility|"sdk"|^\s*python\s*='} | Select-Object -First 8) -join ' | '; if($r[1] -eq 'Runtime configuration'){$hint=($lines|Select-Object -First 8)-join ' | '}}catch{$warnings += "Cannot read: $rel"}
    }
    $rows.Add([pscustomobject]@{Path=$rel;Category=$r[1];Recommendation=$r[2];Evidence=$hint})
   }}
   if($rel -match '(^|[\\/])(vendor|third.party|node_modules|site-packages|external|libs)([\\/]|$)'){$rows.Add([pscustomobject]@{Path=$rel;Category='Potential bundled dependency';Recommendation='Review provenance and unmanaged components';Evidence=''})}
  }
 }
 [pscustomobject]@{Rows=$rows;Runtimes=$runtime;Commands=$commands;Licenses=$licenses;Languages=(($langs.GetEnumerator()|Sort-Object Name|ForEach-Object {"$($_.Name): $($_.Value)"}) -join ', ');Count=$count;Warnings=$warnings}
}

'@
  $body=@'
  $git=Get-Command git.exe -ErrorAction SilentlyContinue;$commit='Unknown';$root=$null
  if($inputPath -match '^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/?$'){
   if(!$git){throw 'Git for Windows is required for remote repositories.'}
   if($revision -and ($revision -notmatch '^[A-Za-z0-9][A-Za-z0-9._/-]*$' -or $revision.Contains('..'))){throw 'Invalid revision.'}
   $root=Join-Path ([IO.Path]::GetTempPath()) ('ISO-Discovery-'+[guid]::NewGuid())
   $progressState.Stage='Downloading repository...'
   & $git.Source -c core.hooksPath=NUL -c protocol.file.allow=never -c submodule.recurse=false clone --quiet --no-checkout -- $inputPath $root 2> (Join-Path $env:TEMP 'ISO-Git-diagnostic.log') | Out-Null
   if($LASTEXITCODE -ne 0){throw 'Git clone failed. Check URL, connectivity and Git configuration.'}
   $target='HEAD';if($revision){$target=$revision; $old=$ErrorActionPreference;try{$ErrorActionPreference='Continue'; & $git.Source -C $root rev-parse --verify "origin/$revision" 2>$null | Out-Null;if($LASTEXITCODE -eq 0){$target="origin/$revision"}}finally{$ErrorActionPreference=$old}}
   $commit=(& $git.Source -C $root rev-parse --verify "$target^{commit}" 2>$null | Out-String).Trim()
   if($LASTEXITCODE -ne 0 -or $commit -notmatch '^[a-fA-F0-9]{40}$'){throw 'Unable to resolve requested revision.'}
   $progressState.Stage='Checking repository incident intelligence before checkout...'
   $preIntel=@(Get-RepositoryIntel $inputPath $revision $commit)
   if(@($preIntel|Where-Object Status -eq 'Reported malicious match').Count){throw ('Reported malware match before checkout: '+(($preIntel|Where-Object Status -eq 'Reported malicious match'|ForEach-Object Reference) -join '; '))}
   $target=$commit
   $progressState.Stage='Checking out resolved revision...'
   & $git.Source -C $root -c core.hooksPath=NUL -c submodule.recurse=false -c filter.lfs.smudge= -c filter.lfs.process= -c filter.lfs.required=false checkout --quiet --detach $target 2> (Join-Path $env:TEMP 'ISO-Git-diagnostic.log') | Out-Null
   if($LASTEXITCODE -ne 0){throw 'Revision checkout failed.'}
  }else{$progressState.Stage='Inspecting local repository...';if($revision){throw 'Revision selection is only supported for remote repositories.'};$root=(Resolve-Path -LiteralPath $inputPath).ProviderPath;if(!(Test-Path -LiteralPath $root -PathType Container)){throw 'Select a directory.'}}
  $root=[IO.Path]::GetFullPath($root).TrimEnd('\'); if($root -match '^[A-Za-z]:$'){throw 'Select a repository folder, not a drive root.'}; if((Get-Item -LiteralPath $root).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Repository root must not be a symbolic link or junction.'}
  if($git -and (Test-Path -LiteralPath (Join-Path $root '.git'))){$commit=(& $git.Source -C $root rev-parse HEAD 2>$null | Out-String).Trim()}
  $progressState.Stage='Identifying dependency files...'; $result=Discover $root
  $progressState.Stage='Checking known malicious software intelligence...'
  $intel=@(if($preIntel){$preIntel}else{Get-RepositoryIntel $inputPath $revision $commit}; if($inputPath -match '^https://github\.com/'){Get-StaticIntel $root $result}else{New-IntelRow 'Coverage' 'Local dependencies' 'Unable to verify' '' 'Local package identifiers not submitted to public service.'})

  [pscustomobject]@{Root=$root;Commit=$commit;Result=$result;Intel=$intel}

'@
  if($refreshRoot){$body=@'
 $progressState.Stage='Refreshing malware intelligence...'
 $intel=@(Get-RepositoryIntel $inputPath $revision $refreshCommit; if($inputPath -match '^https://github\.com/'){Get-StaticIntel $refreshRoot $refreshResult}else{New-IntelRow 'Coverage' 'Local dependencies' 'Unable to verify' '' 'Local package identifiers not submitted to public service.'})
 [pscustomobject]@{Result=$refreshResult;Intel=$intel}
'@
  }
  $code='param($inputPath,$revision,$progressState,$githubState,$githubToken,$refreshRoot,$refreshCommit,$refreshResult)'+"`n"+'$ErrorActionPreference="Stop"'+"`n"+$defs+"`n"+$body
  [void]$ps.AddScript($code).AddArgument($inputPath).AddArgument($revision).AddArgument($script:progressState).AddArgument($githubState).AddArgument($githubToken).AddArgument($refreshRoot).AddArgument($refreshCommit).AddArgument($refreshResult)
  $priorPrompt=$env:GIT_TERMINAL_PROMPT;$env:GIT_TERMINAL_PROMPT='0'
  try{
   $async=$ps.BeginInvoke()
   while(!$async.IsCompleted){[Windows.Forms.Application]::DoEvents();[Threading.Thread]::Sleep(30)}
   $output=@($ps.EndInvoke($async));if($output.Count -ne 1 -or !$output[0].Result){throw 'Discovery worker did not return a valid assessment.'};return $output[0]
  }finally{$env:GIT_TERMINAL_PROMPT=$priorPrompt}
 }finally{$ps.Dispose()}
}

function Stop-ScanAnimation {$spinnerTimer.Stop();$spinner.Visible=$false;$activity.Visible=$false}
function Reset-ScanPresentation {
 Stop-ScanAnimation;$script:spinnerAngle=0;$spinLabel.Text='Ready';$scanStatus.Text='Not performed';$script:started=$null;$script:lastActivity=$null;$script:cancelled=$false;$script:activeMethod=$null;$script:activeManifest=$null;$script:stdout=$null;$script:stderr=$null;$logButton.Enabled=$false
}
$spinLabel=New-Object Windows.Forms.Label;$spinLabel.AutoSize=$true;$spinLabel.Text='Ready';$scanBar.Controls.Add($spinLabel)
$timer=New-Object Windows.Forms.Timer;$timer.Interval=750
$timer.Add_Tick({
 if(!$script:scanProcess){return}
 if($script:cancelProcess){
  if(!$script:cancelProcess.HasExited){return}
  $killCode=$script:cancelProcess.ExitCode;$script:cancelProcess.Dispose();$script:cancelProcess=$null
  if($killCode -ne 0 -and !$script:scanProcess.HasExited){$script:cancelled=$false;$cancelScan.Enabled=$true;$scanStatus.Text='Cancellation failed; retry or check VM processes.';return}
 }
 try{
  $out=Read-ScanLog $script:stdout $true;$err=Remove-ProgressXml (Read-ScanLog $script:stderr $true);$live=$out+"`r`n"+$err
  if($live -cne $scanOutput.Text){$script:lastActivity=Get-Date;$scanOutput.Text=$live;$scanOutput.SelectionStart=$scanOutput.TextLength;$scanOutput.ScrollToCaret()}
  $elapsed=[int]((Get-Date)-$script:started).TotalSeconds;$idle=[int]((Get-Date)-$script:lastActivity).TotalSeconds
  $spinLabel.Text=if($script:cancelled){'Cancelling...'}else{"$script:activeMethod in progress..."}
  $phase=if($script:cancelled){'Cancelling'}elseif($idle -ge 15){'Waiting for output (process active)'}else{'Running'}
  $scanStatus.Text="$phase | $script:activeMethod | Elapsed: $([TimeSpan]::FromSeconds($elapsed).ToString()) | Last output: $idle s ago"
  if(!$script:scanProcess.HasExited){return}
 }catch{$scanStatus.Text='Log read error; retrying: '+$_.Exception.Message;return}
 $timer.Stop();Stop-ScanAnimation;$spinLabel.Text='Processing results';$code=$null;$state='Results processing failed; inspect logs'
 try{
  $script:scanProcess.WaitForExit();try{$code=$script:scanProcess.ExitCode}catch{}
  $out=Read-ScanLog $script:stdout $false;$err=Read-ScanLog $script:stderr $false
  $parsed=Parse-SCA $out $err $code $script:cancelled;$state=$parsed.Status;$script:reportUrl=$parsed.Url;$openReport.Enabled=[bool]$parsed.Url
  $sections['SCA summary']=@($parsed.Metrics);$sections['SCA vulnerabilities']=@($parsed.Issues|Where-Object Type -eq 'Vulnerability');$sections['SCA outdated libraries']=@($parsed.Issues|Where-Object Type -eq 'Outdated Library');$sections['SCA collectors']=@($parsed.Collectors);$sections['SCA warnings']=@($parsed.Warnings)
  foreach($key in @('SCA summary','SCA vulnerabilities','SCA outdated libraries','SCA collectors','SCA warnings')){Set-Grid $key $sections[$key]}
  $sections['Assessment plan']=@(Get-Plan $script:result)
  $pmText=(@($parsed.Metrics|Where-Object Metric -eq 'Package Manager(s)'|ForEach-Object Value) -join ', ')
  foreach($row in $sections['Assessment plan']){
   $pattern=switch($row.Activity){'Python dependencies'{'PIP|Python'} 'JavaScript dependencies'{'NPM|Yarn|pnpm'} '.NET dependencies'{'NuGet|dotnet'} 'Java dependencies'{'Maven|Gradle'} 'Other managed dependencies'{'Go|Cargo|Composer|Bundler'} default{''}}
   if(!$pattern -and $row.Activity -ne 'Licensing'){continue}
   if($script:cancelled){$row.Status='Scan cancelled; assessment incomplete';continue}
   if(!$parsed.Received -or $code -ne 0){$row.Status='Scan failed or incomplete; review diagnostics';continue}
   if($row.Activity -eq 'Licensing'){$row.Status='SCA results received; manual scope review required';continue}
   $evidence=@($parsed.Collectors|Where-Object {$_.Collector -match $pattern})
   if($evidence.Count -or $pmText -match $pattern){
    if(@($evidence|Where-Object Status -match 'fallback').Count){$row.Status='Completed with warnings; fallback collection used; coverage unverified'}
    elseif($state -eq 'Completed with warnings'){$row.Status="$script:activeMethod completed with warnings; coverage unverified"}
    else{$row.Status="$script:activeMethod completed; coverage unverified"}
   }else{$row.Status='Scan completed; ecosystem collection not confirmed'}
  }
  Set-Grid 'Assessment plan' $sections['Assessment plan'];$resultStatus.Text="$state | Scan ID: $($parsed.ScanID)";$tabs.SelectedTab=$resultsPage
  $brief=@("Requested method: $script:activeMethod", "Exit code: $code",'');foreach($m in $parsed.Metrics){if($m.Metric -in @('Package Manager(s)','Total Libraries','Direct Libraries','Transitive Libraries','Vulnerable Libraries','With Vulnerable Methods','Analysis time')){$brief+="$($m.Metric): $($m.Value)"}}
  $brief+=@('','COLLECTION EVIDENCE');foreach($c in $parsed.Collectors){$brief+="$($c.Collector): $($c.Status)"}
  $reported=@($parsed.Collectors|ForEach-Object {$_.Collector})
  $pm=@($parsed.Metrics|Where-Object Metric -eq 'Package Manager(s)'|ForEach-Object Value) -join ', '
  $gaps=@()
  foreach($option in @(Get-CollectionOptions $script:result)){
   $aliases=switch($option.Collector){'Bundler'{@('Gem','Bundler','Ruby')};'Go modules'{@('Go','Go modules')};'Cargo'{@('Cargo','Rust')};default{@($option.Collector)}}
   if(!@($reported|Where-Object {$_ -in $aliases}).Count -and !@(($pm -split '[,;\s]+')|Where-Object {$_ -in $aliases}).Count){$gaps+=$option.Collector}
  }
  if($gaps.Count){$brief+=@('','POTENTIAL COVERAGE GAPS',('No collection reported for: '+($gaps -join ', ')+'. Verify applicability and inventory in Veracode.'))}
  $brief+=@('','NEXT STEPS')
  $diagnostic=$null
  if($code -ne 0 -and !$script:cancelled){
   $combined=$out+"`n"+$err
   if($combined -match 'UnicodeDecodeError'){$diagnostic='Python dependency file decoding failed. UTF-8 mode is already enabled for this scan. Verify file encoding and selected manifest; do not modify original source or install tools solely for this error.'}
   elseif($combined -match '(?i)ResolutionImpossible|conflicting dependencies'){$diagnostic='Dependency resolution conflict reported. Review incompatible constraints and selected manifest; do not automatically upgrade dependencies.'}
   elseif($combined -match '(?i)No matching distribution found|Could not find a version that satisfies'){$diagnostic='Package distribution unavailable or incompatible. Verify package index access, Python version, platform and dependency constraints.'}
   elseif($combined -match '(?i)CERTIFICATE_VERIFY_FAILED|certificate verify failed'){$diagnostic='Certificate verification failure reported. Verify approved trust configuration and network access; do not bypass TLS.'}
   elseif(!$debugBox.Checked){$diagnostic='Failure cause not established. Retry with Debug mode in an approved isolated environment and inspect logs.'}
   else{$diagnostic='Failure cause not established by known diagnostic rules. Inspect the full diagnostic logs.'}
   $brief+=$diagnostic
  }elseif($parsed.Received -and $code -eq 0 -and !$script:cancelled -and !$parsed.Warnings.Count){$brief+='No additional installation indicated by execution diagnostics alone. Verify inventory and dependency graph in Veracode before deciding.'}
  else{$brief+='Review diagnostics and collector gaps before deciding whether additional software is necessary.'}
  $brief+='Coverage remains unverified. Scan completion is not security approval.'
  if($parsed.Warnings.Count){$brief+=@('','DIAGNOSTICS',("$($parsed.Warnings.Count) diagnostic entries. Open diagnostic logs for full details."))}
  $brief+=@('','POST-SCA MALWARE INTELLIGENCE','Resolved dependency inventory is not available in the existing console parser. Review exact package versions in Veracode; post-scan malware matching not performed.')
  $sections['Post-scan intelligence']=@(New-IntelRow 'Resolved inventory' 'Veracode' 'Unable to verify' '' 'Complete resolved inventory not available from console output.')
  $resultBrief.Text=$brief -join "`r`n"
  $sections['Post-scan guidance']=@([pscustomobject]@{Status=$state;Guidance=$resultBrief.Text})
 }catch{$state='Results processing failed; inspect logs';$resultStatus.Text=$state+': '+$_.Exception.Message}
 finally{
  if($script:cancelled){$state='Cancelled locally - partial results; cloud analysis may continue';$resultStatus.Text=$state;$resultBrief.AppendText("`r`n$state")}
  $script:scanRecords+= [pscustomobject]@{Time=(Get-Date -Format o);Scope=$script:scanRoot;PythonRequirements=$script:activeManifest;Method=$script:activeMethod;ExitCode=$(if($null -eq $code){'Unknown'}else{$code});Status=$state;ElapsedSeconds=$elapsed;ReportUrl=$script:reportUrl;Diagnostics='Coverage unverified; review collector evidence.';LogFolder=$script:logFolder}
  $scanStatus.Text="$state | $elapsed seconds";$scanOutput.AppendText("`r`nLogs: $script:logFolder");$script:scanProcess.Dispose();$script:scanProcess=$null;$startScan.Enabled=$true;$scanChoice.Enabled=$true;$configPage.Enabled=$true;$cancelScan.Enabled=$false;$run.Enabled=$true;$save.Enabled=$true;Stop-ScanAnimation;$spinLabel.Text='Stopped';$source.ReadOnly=$false;$ref.ReadOnly=$false;$browse.Enabled=$true;$readyButton.Enabled=($scanChoice.SelectedIndex -eq 0 -and $null -ne $script:result);$scopeBox.Enabled=($scanChoice.SelectedIndex -eq 0 -and $scopeBox.Items.Count -gt 1);$debugBox.Enabled=$true
  [void][Windows.Forms.MessageBox]::Show($state,'SCA scan finished')
 }
})
$startScan.Add_Click({
 try{
  if($script:busyOperation){return}
  if(!$script:result -or !$script:scanRoot){throw 'Complete repository discovery first.'};if($script:scanProcess){throw 'A scan is already running.'}
  if(@($script:sections['Known malicious intelligence']|Where-Object Status -eq 'Reported malicious match').Count){throw 'Reported malware match: stop and investigate the advisory before scanning.'}
  $agent=Get-ApprovedLauncher;$token=Get-ScanToken;if([string]::IsNullOrWhiteSpace($token)){throw 'Configure API token first.'};
  $req='';$script:activeManifest='Automatic repository discovery'
  if($scanChoice.SelectedIndex -eq 0 -and $scopeBox.SelectedIndex -gt 0){
   $relative=[string]$scopeBox.SelectedItem;$req=[IO.Path]::GetFullPath((Join-Path $script:scanRoot $relative))
   if(!$req.StartsWith($script:scanRoot+'\',[StringComparison]::OrdinalIgnoreCase) -or !(Test-Path -LiteralPath $req -PathType Leaf)){throw 'Selected requirements file is missing or outside repository.'}
   $item=Get-Item -LiteralPath $req;while($item -and $item.FullName -ne $script:scanRoot){if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Requirements file path contains a symbolic link or junction.'};if($item -is [IO.FileInfo]){$item=$item.Directory}else{$item=$item.Parent}}
   $script:activeManifest=$relative
  }
  $script:activeMethod=if($scanChoice.SelectedIndex -eq 1){'Quick SCA'}else{'Full SCA'}
  if($scanChoice.SelectedIndex -eq 1){
   if(!@(Get-CollectionOptions $script:result | Where-Object QuickSCA -eq 'Candidate - verify coverage').Count){[void][Windows.Forms.MessageBox]::Show("Quick SCA cannot proceed for this repository.`r`n`r`nRepository discovery did not identify supported dependency files required for Quick SCA.`r`n`r`nRecommended next steps:`r`n- Select Full SCA if a supported collector is available.`r`n- Obtain a supported dependency lockfile or SBOM from the software publisher.`r`n- Consider alternative security assessments for unsupported components.`r`n`r`nNo SCA scan was started. Your existing repository discovery and malware intelligence results are retained.",'Quick SCA - Scan Requirements Not Met',[Windows.Forms.MessageBoxButtons]::OK,[Windows.Forms.MessageBoxIcon]::Warning);return}
  }
  $script:logFolder=Join-Path ([IO.Path]::GetTempPath()) ('ISO-SCA-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $script:logFolder);$script:stdout=Join-Path $script:logFolder 'stdout.log';$script:stderr=Join-Path $script:logFolder 'stderr.log'
  # Child receives configuration through its environment, not command arguments.
  $child=@'
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$secret=$env:SRCCLR_API_TOKEN
function SafeLine($x){$t=[string]$x;if($secret){$t=$t.Replace($secret,'[REDACTED]')};$t}
try {
 $launcher=$env:ISO_SCA_LAUNCHER;$kind=$env:ISO_SCA_MODE;$root=$env:ISO_SCA_ROOT
 if((Get-FileHash -LiteralPath $launcher -Algorithm SHA256).Hash -ne $env:ISO_SCA_HASH){throw 'Launcher changed after approval.'}
 if($kind -eq '0'){
  . $launcher *>&1 | ForEach-Object {SafeLine $_}
  if(!(Get-Command srcclr -ErrorAction SilentlyContinue)){throw 'Bootstrap did not initialize srcclr.'}
  if(Get-Variable SrcclrVersion -ErrorAction SilentlyContinue){SafeLine "Configured agent version: $SrcclrVersion"}
 }
 Set-Location -LiteralPath $root
 $global:LASTEXITCODE=$null
  $scanArgs=@('scan','.','--loud');if($env:ISO_SCA_QUICK -eq '1'){$scanArgs+='--quick'};if($env:ISO_SCA_DEBUG -eq '1'){$scanArgs+='--debug'}
 if($kind -eq '0'){& srcclr @scanArgs *>&1 | ForEach-Object {SafeLine $_}}else{& $launcher @scanArgs *>&1 | ForEach-Object {SafeLine $_}}
 if($null -eq $LASTEXITCODE){throw 'Agent exit code unavailable; verify scan manually.'};exit $LASTEXITCODE
}catch{SafeLine $_.Exception.Message;exit 1}finally{Remove-Item Env:SRCCLR_API_TOKEN -ErrorAction SilentlyContinue}
'@
  $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($child))
  $settings=@{PYTHONUTF8='1';SRCCLR_API_TOKEN=$token;ISO_SCA_LAUNCHER=$agent;ISO_SCA_MODE=[string]$mode.SelectedIndex;ISO_SCA_DEBUG=$(if($debugBox.Checked){'1'}else{'0'});ISO_SCA_QUICK=$(if($scanChoice.SelectedIndex -eq 1){'1'}else{'0'});ISO_SCA_ROOT=$script:scanRoot;SRCCLR_PIP_REQUIREMENTS_FILE=$(if($req){$req}else{$null});ISO_SCA_HASH=(Get-FileHash -LiteralPath $agent -Algorithm SHA256).Hash}
  $settings['VIRTUALENV_PYTHON']=$null
  $prior=@{};try{foreach($k in $settings.Keys){$prior[$k]=[Environment]::GetEnvironmentVariable($k,'Process');[Environment]::SetEnvironmentVariable($k,$settings[$k],'Process')};$script:scanProcess=Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList @('-NoProfile','-NonInteractive','-EncodedCommand',$encoded) -WorkingDirectory $env:SystemRoot -RedirectStandardOutput $script:stdout -RedirectStandardError $script:stderr -NoNewWindow -PassThru;$null=$script:scanProcess.Handle}finally{foreach($k in $prior.Keys){[Environment]::SetEnvironmentVariable($k,$prior[$k],'Process')};$token=$null;$settings.Clear()}
  $script:started=Get-Date;$script:lastActivity=$script:started;$scanOutput.Clear();$script:spinnerAngle=0;$spinner.Visible=$true;$spinnerTimer.Start();$spinLabel.Text="$script:activeMethod in progress...";$logButton.Enabled=$true;$source.ReadOnly=$true;$ref.ReadOnly=$true;$browse.Enabled=$false;$readyButton.Enabled=$false;$script:reportUrl='';$openReport.Enabled=$false;$resultStatus.Text='Scan running';$resultBrief.Clear();[void]$sections.Remove('Post-scan guidance');foreach($key in @('SCA summary','SCA vulnerabilities','SCA outdated libraries','SCA collectors','SCA warnings')){[void]$sections.Remove($key);Set-Grid $key @()};$sections['Assessment plan']=@(Get-Plan $script:result);Set-Grid 'Assessment plan' $sections['Assessment plan'];$script:barPhase=25;$activity.Visible=$true;$activity.Invalidate();$scopeBox.Enabled=$false;$debugBox.Enabled=$false;$script:cancelled=$false;$startScan.Enabled=$false;$scanChoice.Enabled=$false;$configPage.Enabled=$false;$cancelScan.Enabled=$true;$run.Enabled=$false;$save.Enabled=$false;$scanStatus.Text="Running $script:activeMethod; logs may contain sensitive information despite best-effort redaction.";$timer.Start()
 }catch{[void][Windows.Forms.MessageBox]::Show($_.Exception.Message)}
})
$cancelScan.Add_Click({
 if(!$script:scanProcess -or $script:scanProcess.HasExited){return}
 if([Windows.Forms.MessageBox]::Show('Cancel this scan? Partial results may be incomplete.','Confirm cancellation','YesNo','Warning') -ne 'Yes'){return}
 if($script:scanProcess.HasExited){return}
 $cancelScan.Enabled=$false;$script:cancelled=$true;$spinLabel.Text='Cancelling...';$scanStatus.Text='Cancelling scan...'
 try{
  $killInfo=New-Object Diagnostics.ProcessStartInfo
  $killInfo.FileName=Join-Path $env:SystemRoot 'System32\taskkill.exe';$killInfo.Arguments="/PID $($script:scanProcess.Id) /T /F";$killInfo.UseShellExecute=$false;$killInfo.CreateNoWindow=$true
  $script:cancelProcess=[Diagnostics.Process]::Start($killInfo)
 }catch{$script:cancelled=$false;$cancelScan.Enabled=$true;$scanStatus.Text='Cancellation failed; retry or check VM processes.'}
})
$form.Add_FormClosing({param($sender,$e) if($script:busyOperation){$e.Cancel=$true;return};if($script:scanProcess){$e.Cancel=$true;[void][Windows.Forms.MessageBox]::Show('Cancel the scan or wait for completion before closing.')}})
# Recommend a matching Python major/minor from the launcher inventory; analyst reviews path.
$mode.Add_SelectedIndexChanged({$agentBox.Enabled=($mode.SelectedIndex -eq 1)});$agentBox.Enabled=($mode.SelectedIndex -eq 1)
# Explicit save always includes the selected token; no optional persistence checkbox.
$saveCfg=CButton 'Save Veracode Configuration';$loadCfg=CButton 'Load Veracode Configuration'
$saveCfg.Add_Click({
 $d=$null;$secret=$null;$settings=$null;$check=$null
 try{
  $secret=Get-ScanToken
  if([string]::IsNullOrWhiteSpace($secret)){throw 'Enter an API token before saving configuration.'}
  if([string]::IsNullOrWhiteSpace($bootBox.Text)){throw 'Enter the bootstrap path before saving.'}
  if([Windows.Forms.MessageBox]::Show('Save the token encrypted for this Windows account and computer?','Confirm credential storage','YesNo') -ne 'Yes'){return}
  $secureSave=ConvertTo-SecureString -String $secret -AsPlainText -Force;try{$encrypted=ConvertFrom-SecureString $secureSave}finally{$secureSave.Dispose()};$settings=@{SchemaVersion=4;Path=$bootBox.Text;SHA256=$hashBox.Text;TokenDPAPI=$encrypted}
  $d=New-Object Windows.Forms.SaveFileDialog;$d.Filter='JSON (*.json)|*.json';$d.FileName='ISO-bootstrap.json';$d.OverwritePrompt=$true
  if($d.ShowDialog() -eq 'OK'){
   if($script:scanRoot -and [IO.Path]::GetFullPath($d.FileName).StartsWith($script:scanRoot+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Do not save credentials inside the scanned repository.'}
   $settings|ConvertTo-Json|Set-Content -LiteralPath $d.FileName -Encoding UTF8 -ErrorAction Stop
   $check=Get-Content -LiteralPath $d.FileName -Raw -ErrorAction Stop|ConvertFrom-Json -ErrorAction Stop
   if($check.TokenDPAPI -cne $encrypted -or $check.Path -cne $settings.Path -or $check.SHA256 -cne $settings.SHA256){throw 'Saved configuration verification failed.'}
   $configStatus.Text='Saved and verified: bootstrap path, SHA-256 hash and API token (Windows DPAPI encrypted).'
  }
 }catch{$configStatus.Text='Configuration not verified as saved. Check required fields and file permissions.';[void][Windows.Forms.MessageBox]::Show('Save failed or was not verified. Ensure a token and bootstrap path are entered and the destination is writable.','Configuration')}
 finally{$secret=$null;$check=$null;if($settings){$settings.Clear()};if($d){$d.Dispose()}}
})
$loadCfg.Add_Click({
 $d=$null;$secure=$null;$ptr=[IntPtr]::Zero;$restored=$null
 try{
  $d=New-Object Windows.Forms.OpenFileDialog;$d.Filter='JSON (*.json)|*.json'
  if($d.ShowDialog() -ne 'OK'){return}
  $j=Get-Content -LiteralPath $d.FileName -Raw -ErrorAction Stop|ConvertFrom-Json -ErrorAction Stop
  if(!$j.PSObject.Properties['Path'] -or !$j.PSObject.Properties['SHA256']){throw 'Invalid settings file.'}
  $bootBox.Text=[string]$j.Path;$hashBox.Text=[string]$j.SHA256;$trust.Checked=$false
  $tokenBox.Clear();$showToken.Checked=$false
  if($j.PSObject.Properties['ApiToken'] -and $j.ApiToken){
   $tokenBox.Text=[string]$j.ApiToken
   $configStatus.Text='Bootstrap path, SHA-256 hash and API token restored. Independently verify launcher approval and hash again.'
  }elseif($j.PSObject.Properties['TokenDPAPI'] -and $j.TokenDPAPI){
   try{
    $secure=ConvertTo-SecureString -String ([string]$j.TokenDPAPI) -ErrorAction Stop
    $ptr=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    $restored=[Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
    $tokenBox.Text=$restored
    $configStatus.Text='Settings and encrypted token restored. Independently verify launcher approval and hash again.'
   }catch{$tokenBox.Clear();$configStatus.Text='Bootstrap settings loaded, but token could not be decrypted. Enter token manually; use the original Windows account and computer.'}
  }else{$configStatus.Text='Settings loaded without token. Enter token and independently verify launcher approval and hash again.'}
 }catch{$configStatus.Text='Unable to load settings. Check file format and permissions.'}
 finally{if($ptr -ne [IntPtr]::Zero){[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)};if($secure){$secure.Dispose()};$restored=$null;if($d){$d.Dispose()}}
})
# v2.33.13: advisory readiness checks; never execute repository wrappers or build scripts.
# Session-only approval of exact executable content. No approval is inferred from PATH or signature.
$script:versionApprovals=@{}
function Invoke-ReadinessVersion($path,$arguments){
 $full=[IO.Path]::GetFullPath($path)
 if($full.StartsWith('\\') -or ($script:scanRoot -and $full.StartsWith($script:scanRoot.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase))){return [pscustomobject]@{Skipped=$true;ExitCode=-1;Output='Version unverified: unsafe path'}}
 # Reject reparse points in the executable or its ancestors (including junctions).
 $item=Get-Item -LiteralPath $full -Force -ErrorAction Stop
 while($item){if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){return [pscustomobject]@{Skipped=$true;ExitCode=-1;Output='Version unverified: reparse point'}};if($item -is [IO.FileInfo]){$item=$item.Directory}else{$item=$item.Parent}}
 $hash=(Get-FileHash -LiteralPath $full -Algorithm SHA256 -ErrorAction Stop).Hash
 $key=$full+'|'+$hash
 if(!$script:versionApprovals.ContainsKey($key)){
  $choice=[Windows.Forms.MessageBox]::Show("Approve this installed tool for fixed version commands during this session?`r`n$full`r`nOnly approve department-authorized software.",'Approve local version check','YesNo')
  $script:versionApprovals[$key]=($choice -eq 'Yes')
 }
 if(!$script:versionApprovals[$key]){return [pscustomobject]@{Skipped=$true;ExitCode=-1;Output='Detected; version not approved'}}
 $psi=New-Object Diagnostics.ProcessStartInfo
 $psi.UseShellExecute=$false;$psi.CreateNoWindow=$true;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true;$psi.WorkingDirectory=$env:SystemRoot
 $psi.FileName=$full;$psi.Arguments=$arguments
 if([IO.Path]::GetExtension($full) -in @('.cmd','.bat')){
  if($full -match '[%&|<>^!"\r\n]'){return [pscustomobject]@{Skipped=$true;ExitCode=-1;Output='Version unverified: unsafe wrapper path'}}
  $psi.FileName=Join-Path $env:SystemRoot 'System32\cmd.exe';$psi.Arguments='/d /s /c ""'+$full+'" '+$arguments+'"'
 }
 # Do not inherit repository-local or relative PATH entries, or Python import overrides.
 $safePath=@(foreach($d in ($env:Path -split ';')){if($d -and [IO.Path]::IsPathRooted($d) -and !$d.StartsWith('\\')){try{$f=[IO.Path]::GetFullPath($d);if(!$script:scanRoot -or ($f -ne $script:scanRoot -and !$f.StartsWith($script:scanRoot.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase))){$f}}catch{}}})
 $psi.EnvironmentVariables['PATH']=$safePath -join ';';$psi.EnvironmentVariables.Remove('PYTHONPATH');$psi.EnvironmentVariables.Remove('PYTHONHOME');$psi.EnvironmentVariables.Remove('SRCCLR_API_TOKEN')
 if([IO.Path]::GetFileName($full) -ieq 'python.exe'){$psi.Arguments='-I '+$arguments}
 $proc=New-Object Diagnostics.Process;$proc.StartInfo=$psi
 try{
  [void]$proc.Start();$stdout=$proc.StandardOutput.ReadToEndAsync();$stderr=$proc.StandardError.ReadToEndAsync()
   $deadline=[DateTime]::UtcNow.AddSeconds(10);while(!$proc.HasExited -and [DateTime]::UtcNow -lt $deadline){[Windows.Forms.Application]::DoEvents();[Threading.Thread]::Sleep(30)}
  if(!$proc.HasExited){try{$proc.Kill()}catch{};return [pscustomobject]@{Skipped=$false;ExitCode=-1;Output='Version check timed out (10 seconds)'}}
  if(!$stdout.Wait(1000) -or !$stderr.Wait(1000)){return [pscustomobject]@{Skipped=$false;ExitCode=-1;Output='Version output incomplete'}}
  $output=(($stdout.Result+"`n"+$stderr.Result) -split '\r?\n' | Where-Object {$_} | Select-Object -First 4) -join ' | '
  return [pscustomobject]@{Skipped=$false;ExitCode=$proc.ExitCode;Output=$output}
 }finally{$proc.Dispose()}
}
function Get-Readiness($r){
 $specs=@(
 @('Python','Python / pip|Python project|Python lock file|Pipenv','python.exe','--version','https://www.python.org/downloads/windows/'),
 @('pip','Python / pip','python.exe','-m pip --version','https://pip.pypa.io/en/stable/installation/'),
 @('Node.js','JavaScript','node.exe','--version','https://nodejs.org/en/download'),
 @('npm','JavaScript / npm ecosystem','npm.cmd','--version','https://nodejs.org/en/download'),
 @('Yarn','JavaScript lock file','yarn.cmd','--version','https://yarnpkg.com/getting-started/install'),
 @('pnpm','JavaScript lock file','pnpm.cmd','--version','https://pnpm.io/installation'),
 @('Java JDK','Maven|Gradle','javac.exe','-version','https://adoptium.net/'),
 @('Maven','Maven','mvn.cmd','--version','https://maven.apache.org/download.cgi'),
 @('Gradle','Gradle','gradle.bat','--version','https://gradle.org/releases/'),
 @('.NET SDK','NuGet','dotnet.exe','--list-sdks','https://dotnet.microsoft.com/download'),
 @('Go','Go modules','go.exe','version','https://go.dev/dl/'),
 @('Cargo','Cargo','cargo.exe','--version','https://rustup.rs/'),
 @('PHP','Composer','php.exe','--version','https://windows.php.net/download/'),
 @('Composer','Composer','composer.bat','--version','https://getcomposer.org/download/'),
 @('Ruby','Bundler','ruby.exe','--version','https://rubyinstaller.org/'),
 @('Bundler','Bundler','bundle.bat','--version','https://bundler.io/'),
 @('Poetry','Python lock file','poetry.exe','--version','https://python-poetry.org/docs/'),
 @('Pipenv','Pipenv|Python lock file','pipenv.exe','--version','https://pipenv.pypa.io/'))
 $ind=@($r.Runtimes.ToArray())
 foreach($e in @($r.Rows | Where-Object {$_.Category -ne 'Potential bundled dependency'} | Sort-Object Path -Unique)){
  $leaf=[IO.Path]::GetFileName($e.Path);$p=Join-Path $script:scanRoot $e.Path
  if($leaf -notin @('package.json','global.json','go.mod','pom.xml','build.gradle','build.gradle.kts','.python-version','.nvmrc','.node-version','pyproject.toml','Gemfile','Gemfile.lock','.ruby-version')){continue}
  try{if((Get-Item -LiteralPath $p).Length -gt 1048576){continue};$c=Get-Content -LiteralPath $p -Raw
   $extra=@()
   if($leaf -eq '.ruby-version' -and $c.Trim()){$extra+=,@('Ruby',$c.Trim())}
   if($leaf -eq 'Gemfile' -and $c -match '(?m)^\s*ruby\s+["'']([^"'']+)["'']'){$extra+=,@('Ruby',$Matches[1])}
   if($leaf -eq 'Gemfile.lock'){
    if($c -match '(?m)^RUBY VERSION\s*\r?\n\s*ruby\s+([^\r\n]+)'){$extra+=,@('Ruby',$Matches[1].Trim())}
    if($c -match '(?m)^BUNDLED WITH\s*\r?\n\s*([^\r\n]+)'){$extra+=,@('Bundler',$Matches[1].Trim())}
    foreach($m in [regex]::Matches($c,'(?m)^\s{4,}bundler\s+\(([^)]+)\)')){$extra+=,@('Bundler',$m.Groups[1].Value)}
   }
   if($leaf -eq 'global.json'){$j=$c|ConvertFrom-Json;if($j.sdk.version){$extra+=,@('.NET SDK',[string]$j.sdk.version)}}
   if($leaf -eq 'package.json'){$j=$c|ConvertFrom-Json;if($j.packageManager -match '^(npm|yarn|pnpm)@(.+)$'){$extra+=,@($Matches[1],$Matches[2])}}
   if($leaf -eq 'go.mod' -and $c -match '(?m)^go\s+([\d.]+)'){$extra+=,@('Go',$Matches[1])}
   if($leaf -eq 'pom.xml' -and $c -match '<(?:maven.compiler.release|maven.compiler.target|java.version)>([^<]+)'){$extra+=,@('Java JDK',$Matches[1])}
   if($leaf -match '^build\.gradle' -and $c -match 'JavaLanguageVersion\.of\(\s*(\d+)\s*\)'){$extra+=,@('Java JDK',$Matches[1])}
   foreach($x in $extra){if($x.Count -eq 2){$ind+= [pscustomobject]@{Runtime=$x[0];Version=$x[1];Basis='Declared configuration; verify scope';Path=$e.Path}}}
  }catch{}
 }
 foreach($s in $specs){
  $name=$s[0];$hits=@($r.Rows|Where-Object {$_.Category -match $s[1]})
  if($name -eq 'Yarn'){$hits=@($hits|Where-Object Path -match '(^|[\\/])yarn\.lock$')}
  if($name -eq 'pnpm'){$hits=@($hits|Where-Object Path -match 'pnpm-lock\.yaml$')}
  if($name -eq 'Poetry'){$hits=@($hits|Where-Object Path -match 'poetry\.lock$')}
  if($name -eq 'Pipenv'){$hits=@($hits|Where-Object Path -match 'Pipfile(\.lock)?$')}
  $aliases=switch($name){'Python'{@('python','.python-version','runtime.txt')};'Node.js'{@('node','.nvmrc','.node-version')};'Java JDK'{@('Java JDK','openjdk','eclipse-temurin')};default{@($name)}}
  $req=@($ind|Where-Object {$_.Runtime -in $aliases});
  # Exclude executable paths and shell expressions from version comparison; raw discovery remains exported.
  if($name -in @('Python','Node.js')){$req=@($req|Where-Object {$_.Version.Trim() -match '^(?:[<>=~!^]+\s*)?v?\d+(?:\.\d+)*(?:\.x)?(?:-[a-zA-Z0-9][\w.-]*)?(?:\s*,\s*[<>=~!^]+\s*\d+(?:\.\d+)*)*$'})};if(!$hits.Count -and !$req.Count){continue}
  $path=Find-Installed $s[2]
  $installed='Not found';$state='Missing / review';$action='Provision approved compatible tooling if needed for the selected collector.'
  if($path){$installed='Detected; version not checked';$state='Review required';$action='Verify installed version against evidence and collector requirements.'
   if($true){try{
    $probe=Invoke-ReadinessVersion $path $s[3]
    $installed=$probe.Output;$exit=$probe.ExitCode
    if($probe.Skipped){$state='Review required'}elseif($exit -ne 0){$state='Probe failed'}else{$state='Detected / review'}
    if($exit -eq 0 -and $name -in @('Python','Node.js','npm','pip','Ruby','Bundler') -and $installed -match '(?<!\d)(\d+\.\d+\.\d+)'){
     $actual=[version]$Matches[1];$known=0;$bad=0;$unknown=0
     foreach($q in $req){$v=$q.Version.Trim();if($v -match '^(\d+)\.(\d+)(?:-[\w.-]+)?$'){$known++;if($actual.Major -ne [int]$Matches[1] -or $actual.Minor -ne [int]$Matches[2]){$bad++}}
      elseif($v -match '^(\d+)(?:-[\w.-]+)?$'){$known++;if($actual.Major -ne [int]$Matches[1]){$bad++}}
      elseif($v -match '^>=\s*(\d+\.\d+(?:\.\d+)?)$'){$known++;$min=$Matches[1];if(($min -split '\.').Count -eq 2){$min+='.0'};if($actual -lt [version]$min){$bad++}}
      elseif($v -match '^(\d+\.\d+\.\d+)$'){$known++;if($actual -ne [version]$Matches[1]){$bad++}}else{$unknown++}}
     if($bad){$state='Version mismatch / review'}elseif($known -and !$unknown){$state='Version indicators match';$action='Verify collector and project build compatibility before scanning.'}
    }
   }catch{$state='Probe failed';$installed=$_.Exception.Message}}
  }
  $required=($req|ForEach-Object {$_.Version}|Select-Object -Unique) -join '; ';if(!$required){$required='Not specified / review project documentation'}
  [pscustomobject]@{Tool=$name;Status=$state;ProjectVersion=$required;Installed=$installed;Executable=$path;Evidence=(($req|ForEach-Object {"$($_.Path): $($_.Version) [$($_.Basis)]"}) -join '; ');Manifest=(($hits|Select-Object -ExpandProperty Path -Unique|Select-Object -First 8) -join '; ');Action=$action;OfficialDownload=$s[4]}
 }
}
$readyPage=New-Object Windows.Forms.TabPage;$readyPage.Text='Scan readiness';$tabs.TabPages.Add($readyPage)
# Explicit layout rows avoid overlapping docked controls and hidden column headers.
$readyLayout=New-Object Windows.Forms.TableLayoutPanel;$readyLayout.Dock='Fill';$readyLayout.ColumnCount=1;$readyLayout.RowCount=6;$readyLayout.Padding=New-Object Windows.Forms.Padding(8)
foreach($h in @(76,42,38,42)){[void]$readyLayout.RowStyles.Add((New-Object Windows.Forms.RowStyle([Windows.Forms.SizeType]::Absolute,$h)))}
[void]$readyLayout.RowStyles.Add((New-Object Windows.Forms.RowStyle([Windows.Forms.SizeType]::Percent,35)))
[void]$readyLayout.RowStyles.Add((New-Object Windows.Forms.RowStyle([Windows.Forms.SizeType]::Percent,65)))
$readyPage.Controls.Add($readyLayout)
$readyHeader=New-Object Windows.Forms.Label;$readyHeader.Dock='Fill';$readyHeader.Text="SCAN READINESS | Full SCA First`r`nReview recommended actions. Install approved tools only when needed. Installed version checks run automatically for session-approved tools.";$readyLayout.Controls.Add($readyHeader,0,0)
$readyBar=New-Object Windows.Forms.FlowLayoutPanel;$readyBar.Dock='Fill';$readyBar.WrapContents=$true;$readyLayout.Controls.Add($readyBar,0,1)
$readyButton=New-Object Windows.Forms.Button;$readyButton.Text='Refresh Toolchain Readiness';$readyButton.AutoSize=$true;$readyBar.Controls.Add($readyButton)
$readyNote=New-Object Windows.Forms.Label;$readyNote.Dock='Fill';$readyNote.Text='Not assessed. Discover a repository to assess automatically.';$readyLayout.Controls.Add($readyNote,0,2)
$scopeBar=New-Object Windows.Forms.FlowLayoutPanel;$scopeBar.Dock='Fill';$scopeBar.WrapContents=$true;$readyLayout.Controls.Add($scopeBar,0,3)
$scopeLabel=New-Object Windows.Forms.Label;$scopeLabel.Text='Installation recommendation mode:';$scopeLabel.AutoSize=$true;$scopeBar.Controls.Add($scopeLabel)
$readyScope=New-Object Windows.Forms.ComboBox;$readyScope.DropDownStyle='DropDownList';$readyScope.Width=350;[void]$readyScope.Items.Add('Evaluate installation necessity (all ecosystems)');[void]$readyScope.Items.Add('Python pip prerequisites only');[void]$readyScope.Items.Add('Native collection prerequisites (all ecosystems)');$readyScope.SelectedIndex=0;$scopeBar.Controls.Add($readyScope)
$readyGrid=New-Object Windows.Forms.DataGridView;$readyGrid.Dock='Fill';$readyGrid.ReadOnly=$true;$readyGrid.AllowUserToAddRows=$false;$readyGrid.AllowUserToDeleteRows=$false;$readyGrid.RowHeadersVisible=$false;$readyGrid.ColumnHeadersVisible=$true;$readyGrid.ColumnHeadersHeightSizeMode='AutoSize';$readyGrid.AutoGenerateColumns=$false;$readyGrid.AutoSizeColumnsMode='Fill';$readyGrid.DefaultCellStyle.WrapMode='True';$readyGrid.AutoSizeRowsMode='AllCells';$readyGrid.SelectionMode='FullRowSelect';$readyGrid.MultiSelect=$false;$readyGrid.BackgroundColor=[Drawing.Color]::White
foreach($def in @(@('Tool','Software',20),@('RecommendedVersion','Version guidance',22),@('DisplayInstalled','Installed',18),@('Necessity','Installation necessity',25))){$col=New-Object Windows.Forms.DataGridViewTextBoxColumn;$col.Name=$def[0];$col.DataPropertyName=$def[0];$col.HeaderText=$def[1];$col.FillWeight=$def[2];$col.MinimumWidth=65;[void]$readyGrid.Columns.Add($col)}
$readyLayout.Controls.Add($readyGrid,0,4);$grids['Scan readiness']=$readyGrid
$readyDetails=New-Object Windows.Forms.TabControl;$readyDetails.Dock='Fill';$readyLayout.Controls.Add($readyDetails,0,5)
$actionPage=New-Object Windows.Forms.TabPage;$actionPage.Text='Recommended next steps';$readyDetails.TabPages.Add($actionPage)
$actionText=New-Object Windows.Forms.RichTextBox;$actionText.Dock='Fill';$actionText.ReadOnly=$true;$actionText.DetectUrls=$true;$actionText.BackColor=[Drawing.Color]::White;$actionPage.Controls.Add($actionText)
$detailPage=New-Object Windows.Forms.TabPage;$detailPage.Text='Selected software - evidence';$readyDetails.TabPages.Add($detailPage)
$detailText=New-Object Windows.Forms.RichTextBox;$detailText.Dock='Fill';$detailText.ReadOnly=$true;$detailText.DetectUrls=$true;$detailText.BackColor=[Drawing.Color]::White;$detailPage.Controls.Add($detailText)
function Add-ScopeGuidance($item,$mode,$r){
 $v=[string]$item.ProjectVersion;$name=$item.Tool;$missing=$item.Status -eq 'Missing / review'
 $pipScope=$name -in @('Python','pip');$outside=$mode -eq 1 -and !$pipScope
 $version=$v
 if($name -in @('Python','Node.js')){$version=(($v -split ';\s*'|ForEach-Object {if($_ -match '^(\d+(?:\.\d+)?)-[\w.-]+$'){"$($Matches[1]).x (image series)"}else{$_}}|Select-Object -Unique) -join '; ')}
 if($v -match '^(\d+(?:\.\d+)?)-[\w.-]+$'){$version="$($Matches[1]).x (inferred)"}
 if($name -eq 'Node.js' -and $v -match '^22-bookworm-slim;\s*>=22\.12\.0$'){$version='22.x (>=22.12.0; inferred series)'}
 if($v -like 'Not specified*'){$version='Not specified'}
 $display=$item.Installed
 if($display -match '^(?:Python |pip |v)?(\d+\.\d+\.\d+|\d+\.\d+)(?:\s|$)'){$display=$Matches[1]}
 $necessity='Review required';$reason='Verify collector support, project requirements and alternative collection methods before installing.'
 $impact='Coverage is not established by this readiness check.'
 $hint='Review the project documentation and collector requirements; do not install solely because a tool is absent.'
 $lock=@($r.Rows|Where-Object {$_.Path -match '(^|[\\/])package-lock\.json$'}).Count -gt 0
 if($outside){$necessity='Outside selected scope';$reason='Not needed for the intended Python pip collection.';$impact='Other ecosystems may still be attempted by the root Full SCA scan; verify their coverage separately.';$hint='No installation recommended for this scope.'}
 elseif($pipScope -and ($mode -eq 1 -or @($r.Rows|Where-Object Category -eq 'Python / pip').Count -gt 0)){
  $reason='Native pip dependency resolution needs a compatible Python interpreter and its pip module.';$impact='Without working Python and pip, native pip collection may fail.'
  if($missing){$necessity='Installation required for native pip';$hint='Provision an approved compatible Python distribution with pip; verify pip using that interpreter.'}
  elseif($item.Status -eq 'Version indicators match'){$necessity='Version match; verify collector';$hint='No additional installation indicated by version evidence.'}
  else{$necessity='Detected; review';$hint='Verify the selected interpreter and pip version/functionality; do not reinstall solely on this result.'}
 }elseif($name -in @('Node.js','npm')){
  $reason='Node.js and npm support native JavaScript dependency collection.'
  if($lock){$reason+=' A package-lock.json is present; lock-file collection may be an alternative if supported.'}
  $impact='Without native tools, collection may fall back or fail; confirm actual JavaScript inventory in Veracode.'
  if($missing){$necessity='Conditional installation';if($mode -eq 2){$necessity='Needed for native npm'};$hint='First verify whether native npm collection is necessary. If needed, provision one approved compatible Node.js distribution including npm.';if($mode -eq 2){$hint='For preferred native npm collection, provision one approved compatible Node.js distribution including npm, or choose an alternative collection method.'};if($version -like '22.x*'){$hint+=' Consider patched Node.js 22.x, at least 22.12.0.'}}
  else{$necessity='Detected; review';$hint='Verify installed version and collector compatibility; no automatic installation recommended.'}
 }elseif($name -in @('Ruby','Bundler','Java JDK','Maven','Gradle','.NET SDK','Go','PHP','Composer','Poetry','Pipenv','Yarn')){
  $reason='Native Full SCA preparation: verify the applicable collector, project build and runtime compatibility.'
  $impact='Missing native tooling can prevent dependency resolution; alternative collection may have reduced coverage.'
  if($missing){$necessity='Needed for native collection';$hint='Provision approved compatible tooling only after reviewing project version evidence and collector requirements. Do not assume the latest version is compatible.'}
  else{$necessity='Detected; review';$hint='Verify version compatibility and collector functionality.'}
  if($name -in @('Ruby','Bundler')){$hint+=' Review Gemfile, Gemfile.lock and legacy gem constraints together; do not install obsolete runtimes without explicit approval.'}
 }elseif(!$missing -and $item.Status -eq 'Version indicators match'){$necessity='Version match; verify collector';$hint='No additional installation indicated by version evidence.'}
 elseif(!$missing){$necessity='Detected; review'}
 if(!$outside -and $item.Status -in @('Probe failed','Version mismatch / review')){$necessity='Review required';$hint='Resolve the failed version check or version mismatch before relying on this collection method.'}
 if($missing -and $name -in @('Ruby','Bundler') -and @($r.Rows|Where-Object Path -match 'Gemfile\.lock$').Count){$necessity='Conditional installation';$hint='Attempt Full SCA with existing lock evidence if authorized. Install compatible Ruby/Bundler only if collection gaps require them.';$impact='Native collection or analysis depth may be limited; verify results in Veracode.'}
 $item|Add-Member -NotePropertyMembers @{RecommendedVersion=$version;DisplayInstalled=$display;Necessity=$necessity;Scope=$readyScope.Text;Reason=$reason;CoverageImpact=$impact;ScopeAction=$hint} -Force
 return $item
}
# Vendor support matrix snapshot; only recognized evidence is evaluated. Not a collector test.
function Get-CollectionOptions($r){
 $catalog=@(
 @('pip','Python / pip','(?!)','No','Yes'),
 @('Pipenv','Pipenv|Python lock file','Pipfile\.lock$','Yes','Yes'),
 @('Poetry','Python lock file','poetry\.lock$','Yes','No'),
 @('npm','JavaScript / npm ecosystem','(package-lock\.json|npm-shrinkwrap\.json)$','Yes','Yes'),
 @('Yarn','JavaScript lock file','yarn\.lock$','Yes','Yes'),
 @('Maven','Maven','(?!)','No','Yes'),
 @('Gradle','Gradle','(?!)','No','Yes'),
 @('NuGet','NuGet','(packages\.lock\.json|project\.assets\.json)$','Yes','Yes'),
 @('Go modules','Go modules','go\.sum$','Yes','Yes'),
 @('Bundler','Bundler','Gemfile\.lock$','Yes','Yes'),
 @('Composer','Composer','composer\.lock$','Yes','No'),
 @('Cargo','Cargo','(?!)','Unverified','Unverified'),
 @('pnpm','JavaScript lock file','pnpm-lock\.yaml$','Unverified','Unverified'))
 foreach($c in $catalog){
  # Match exact basenames independently of discovery category; nested paths are supported.
  $locks=@($r.Rows|Where-Object {($_.Path -split '[\\/]')[-1] -match ('^(?:'+$c[2]+')$')}|Select-Object -ExpandProperty Path -Unique)
  $hits=@($r.Rows|Where-Object Category -match $c[1]);if(!$hits.Count -and !$locks.Count){continue}
  if($c[0] -eq 'Pipenv' -and !$locks.Count -and !@($hits|Where-Object {($_.Path -split '[\\/]')[-1] -eq 'Pipfile'}).Count){continue}
  if($c[0] -in @('Poetry','Yarn','pnpm') -and !$locks.Count){continue}
  $quick=if($c[3] -eq 'No'){'Not supported'}elseif($c[3] -eq 'Unverified'){'Support unverified'}elseif($locks.Count){'Candidate - verify coverage'}else{'Supported; lock evidence not detected'}
  [pscustomobject]@{Collector=$c[0];FullSCA=$(if($c[3] -eq 'Unverified'){'Unverified'}else{'Supported'});QuickSCA=$quick;VulnerableMethods=$c[4];LockEvidence=($locks -join '; ');Source='https://docs.veracode.com/r/Agent_Based_Scans'}
 }
}
function Get-InstallHint($item){return $item.ScopeAction}
function Show-ReadinessDetails {
 $detailText.Clear();if(!$readyGrid.CurrentRow){return};$item=$readyGrid.CurrentRow.DataBoundItem;if(!$item){return}
 $detailText.Text="SOFTWARE: $($item.Tool)`r`nStatus: $($item.Status)`r`nScope: $($item.Scope)`r`nInstallation necessity: $($item.Necessity)`r`nWhy: $($item.Reason)`r`nCoverage impact: $($item.CoverageImpact)`r`nProject version indicators: $($item.ProjectVersion)`r`nInstalled: $($item.Installed)`r`nExecutable: $($item.Executable)`r`n`r`nVERSION EVIDENCE`r`n$($item.Evidence)`r`n`r`nMANIFESTS`r`n$($item.Manifest)`r`n`r`nACTION`r`n$(Get-InstallHint $item)`r`n$($item.OfficialDownload)"
}
$readyGrid.Add_SelectionChanged({Show-ReadinessDetails})
$readyGrid.Add_CellDoubleClick({[void][Windows.Forms.MessageBox]::Show($detailText.Text,'Software evidence')})
# Open only URLs from the built-in tool catalog, never repository-provided links.
foreach($rt in @($actionText,$detailText)){$rt.Add_LinkClicked({param($sender,$e) $allowed=@($script:sections['Scan readiness']|ForEach-Object {$_.OfficialDownload});if($e.LinkText -in $allowed){if([Windows.Forms.MessageBox]::Show("Open official download page?`r`n$($e.LinkText)",'Confirm','YesNo') -eq 'Yes'){Start-Process $e.LinkText}}})}
function Reset-Readiness {$readyButton.Enabled=$false;$readyGrid.DataSource=$null;if($intelText){$intelText.Text='Not assessed. Discover a repository.';$researchButton.Enabled=$false};$readyNote.Text='Not assessed. Discover a repository.';$actionText.Text='Discover a repository. Approve local tools when prompted; refresh after environment changes.';$detailText.Clear();$readyScope.SelectedIndex=0}
Reset-Readiness
$readyScope.Add_SelectedIndexChanged({$readyGrid.DataSource=$null;$detailText.Clear();$actionText.Text='Recommendation mode changed. Reassess before using recommendations.';$readyNote.Text='Scope changed; assessment required.';if($script:sections){[void]$script:sections.Remove('Scan readiness');[void]$script:sections.Remove('Collection options');[void]$script:sections.Remove('Readiness summary')}})
function Invoke-ReadinessAssessment {
 if($script:readinessRunning -or $scanChoice.SelectedIndex -ne 0 -or !$script:result -or $script:scanProcess){return}
 $script:readinessRunning=$true
 $ownsActivity=!$script:busyOperation;if($ownsActivity){Start-DiscoveryActivity 'Assessing runtime and toolchain requirements...'}else{$script:progressState.Stage='Assessing runtime and toolchain requirements...'}
 [Windows.Forms.Application]::DoEvents()
 try{
 if($scanChoice.SelectedIndex -eq 1){return}
 if(!$script:result){throw 'Discover repository first.'};if($readyScope.SelectedIndex -eq 1 -and !@($script:result.Rows|Where-Object Category -eq 'Python / pip').Count){throw 'No pip manifest detected; select all ecosystems.'};if($script:scanProcess -and !$script:scanProcess.HasExited){throw 'Wait until scan completes.'}
 $readyButton.Enabled=$false;[void]$script:sections.Remove('Collection options');[void]$script:sections.Remove('Readiness summary');[void]$script:sections.Remove('Scan readiness');$readyGrid.DataSource=$null;$readyNote.Text='Checking tools...';$readyNote.Refresh();$actionText.Clear();$script:sections['Scan readiness']=@(Get-Readiness $script:result | ForEach-Object {Add-ScopeGuidance $_ $readyScope.SelectedIndex $script:result})
 $rows=@($script:sections['Scan readiness']);Set-Grid 'Scan readiness' $rows
 $requiredCount=@($rows|Where-Object {$_.Necessity -match '^(Installation required|Needed for native)'}).Count
 $conditionalCount=@($rows|Where-Object Necessity -eq 'Conditional installation').Count;$outsideCount=@($rows|Where-Object Necessity -eq 'Outside selected scope').Count
 $readyNote.Text="Tools: $($rows.Count) | Native prerequisites missing: $requiredCount | Conditional: $conditionalCount | Outside scope: $outsideCount. Advisory only."
 $active=@($rows|Where-Object Necessity -ne 'Outside selected scope')
 $blocking=@($active|Where-Object {$_.Necessity -match '^(Installation required|Needed for native)' -or $_.Status -in @('Probe failed','Version mismatch / review')})
 $uncertain=@($active|Where-Object {$_.Necessity -eq 'Review required' -or $_.Status -in @('Review required','Detected / review')})
 $missing=@($active|Where-Object Status -eq 'Missing / review')
 $mandatory=@($active|Where-Object {$_.Necessity -match '^(Installation required|Needed for native)'})
 $otherEvidence=@($script:result.Rows|Where-Object {$_.Category -match 'bundled|container|binary|install'})
 $overall='Ready to attempt scan';$proceed='Evaluated version indicators match. You may attempt SCA in an approved scanning environment; coverage is unverified.'
 if($blocking.Count){$overall='Action required';$proceed='Resolve known missing native prerequisites, failed version probes or version mismatches before relying on the selected method. Alternative collection may be possible.'}
 elseif(!$active.Count){$overall='Unable to determine';$proceed='Complete approved version checks and review unresolved tool or collector requirements before deciding whether to scan.'}
 elseif($conditionalCount -or $uncertain.Count -or $outsideCount -or $otherEvidence.Count){$overall='Ready with conditions';$proceed='You may attempt SCA after reviewing the conditions below. Successful collection and coverage are not assured.'}
 $install='No additional installation immediately indicated by evaluated rules. This is not a complete prerequisite certification.'
 if($mandatory.Count){$install='Native prerequisites to address: '+(($mandatory|ForEach-Object {"$($_.Tool) ($($_.RecommendedVersion))"}) -join '; ')+'. Review alternatives and use approved distributions; Python/pip and Node.js/npm normally share an installation.'}
 elseif($missing.Count){$install='No mandatory installation established. Review missing tools before installing: '+(($missing|ForEach-Object {"$($_.Tool) ($($_.RecommendedVersion))"}) -join '; ')+'.'}
 if($overall -eq 'Unable to determine'){$install='Installation necessity is not fully established. '+$install}
 $limits='Collector functionality and project build compatibility have not been tested. Verify actual component inventory in Veracode.'
 if($conditionalCount){$limits+=' Conditional tools may affect dependency coverage: '+(($active|Where-Object Necessity -eq 'Conditional installation'|ForEach-Object Tool) -join ', ')+'.'}
 if($outsideCount){$limits+=' Other ecosystems are outside this recommendation mode, not excluded from the actual scan.'}
 if($otherEvidence.Count){$limits+=' Review container, bundled component and installation evidence separately where applicable.'}
 $options=@(Get-CollectionOptions $script:result)
 $script:sections['Collection options']=$options
 $quickText=if(!$options.Count){'Unable to determine'}elseif(@($options|Where-Object QuickSCA -ne 'Candidate - verify coverage').Count){'Partial or unverified - not a substitute for Full SCA'}else{'Candidate to attempt - coverage unverified'}
 $script:sections['Readiness summary']=@([pscustomobject]@{OverallStatus=$overall;QuickReadiness=$quickText;RecommendationMode=$readyScope.Text;Proceed=$proceed;Installation=$install;Limitations=$limits;VersionChecks=$true;VersionCheckPolicy='Session-approved local tools only; skipped checks remain unverified';AssessedAt=(Get-Date -Format o)})
 $readyNote.Text="Overall: $overall | Tools: $($rows.Count) | Native prerequisites: $requiredCount | Conditional installations: $conditionalCount"
 $lines=@("FULL SCA READINESS: $overall",$proceed,'','INSTALLATION',$install,'','NEXT STEPS','Confirm configuration and intended manifest. Attempt Full SCA in an approved isolated VM when feasible. Verify coverage in Veracode; install tools only to address demonstrated gaps.','',"Quick SCA alternative: $quickText",'Quick SCA lacks dependency graph and vulnerable method analysis.','', 'Detailed tool evidence and discovery findings are retained in HTML/CSV exports. Double-click a software row for details.')
 $actionText.Text=($lines -join "`r`n");Show-ReadinessDetails
 }catch{$readyNote.Text="Assessment failed: $($_.Exception.Message)";$actionText.Text='Unable to determine readiness. Reassess after resolving the error.';if($script:sections){[void]$script:sections.Remove('Collection options');[void]$script:sections.Remove('Readiness summary');[void]$script:sections.Remove('Scan readiness')};$readyGrid.DataSource=$null}finally{$script:readinessRunning=$false;if($ownsActivity){Stop-DiscoveryActivity};$readyButton.Enabled=($scanChoice.SelectedIndex -eq 0 -and $null -ne $script:result -and !$script:scanProcess)}
}
$readyButton.Add_Click({Invoke-ReadinessAssessment})

# Simplified navigation: retain detached evidence controls for legacy export handlers.
$readyPage.Text='Scan Readiness';$configPage.Text='Veracode Configuration';$scanPage.Text='Scan Execution';$resultsPage.Text='Scan Results'
# Rebuild visible navigation explicitly; avoid removing and reinserting a live selected page.
$tabs.SuspendLayout()
try {
 $tabs.TabPages.Clear()
 [void]$tabs.TabPages.Add($readyPage)
 [void]$tabs.TabPages.Add($configPage)
 [void]$tabs.TabPages.Add($scanPage)
 [void]$tabs.TabPages.Add($resultsPage)
 $tabs.SelectedIndex=0
 if($tabs.TabPages.Count -ne 4 -or -not [object]::ReferenceEquals($tabs.TabPages[0],$readyPage)){throw 'Navigation initialization failed: Scan Readiness is missing.'}
} finally {$tabs.ResumeLayout($true)}
$readyLayout.Controls.Remove($scopeBar);$readyLayout.RowStyles[0].Height=76
# Move intelligence ahead of software readiness status and grid.
$readyLayout.Controls.Remove($readyNote);$readyLayout.Controls.Remove($readyGrid)
$readyLayout.RowStyles[2].SizeType='Percent';$readyLayout.RowStyles[2].Height=45
$readyLayout.RowStyles[3].SizeType='Absolute';$readyLayout.RowStyles[3].Height=48
$readyLayout.RowStyles[4].SizeType='Percent';$readyLayout.RowStyles[4].Height=30;$readyLayout.RowStyles[5].SizeType='Percent';$readyLayout.RowStyles[5].Height=25
$intelPanel=New-Object Windows.Forms.TableLayoutPanel;$intelPanel.Dock='Fill';$intelPanel.ColumnCount=1;$intelPanel.RowCount=3
[void]$intelPanel.RowStyles.Add((New-Object Windows.Forms.RowStyle([Windows.Forms.SizeType]::Absolute,30)))
[void]$intelPanel.RowStyles.Add((New-Object Windows.Forms.RowStyle([Windows.Forms.SizeType]::Percent,100)))
[void]$intelPanel.RowStyles.Add((New-Object Windows.Forms.RowStyle([Windows.Forms.SizeType]::Absolute,42)))
$intelHeader=New-Object Windows.Forms.Label;$intelHeader.Dock='Fill';$intelHeader.Text='KNOWN MALICIOUS SOFTWARE INTELLIGENCE';$intelPanel.Controls.Add($intelHeader,0,0)
$intelText=New-Object Windows.Forms.RichTextBox;$intelText.Dock='Fill';$intelText.ReadOnly=$true;$intelText.DetectUrls=$false;$intelText.BackColor=[Drawing.Color]::White;$intelText.Text='Not assessed. Discover a repository.';$intelPanel.Controls.Add($intelText,0,1)
$researchButton=New-Object Windows.Forms.Button;$researchButton.Text='Research public security incidents (manual)';$researchButton.AutoSize=$true;$researchButton.Dock='Left';$researchButton.Enabled=$false;$intelPanel.Controls.Add($researchButton,0,2)
$researchButton.Add_Click({Open-ManualIncidentResearch})
$readyLayout.Controls.Add($intelPanel,0,2);$readyLayout.Controls.Add($readyNote,0,3);$readyLayout.Controls.Add($readyGrid,0,4)
$readyLayout.Controls.Remove($readyDetails);$actionPage.Controls.Remove($actionText);$readyLayout.Controls.Add($actionText,0,5)
$resultsPage.Controls.Remove($resultTabs)
$resultBrief=New-Object Windows.Forms.TextBox;$resultBrief.Multiline=$true;$resultBrief.ReadOnly=$true;$resultBrief.ScrollBars='Vertical';$resultBrief.Dock='Fill';$resultsPage.Controls.Add($resultBrief);$resultBrief.BringToFront()
$logButton=New-Object Windows.Forms.Button;$logButton.Text='Open diagnostic logs';$logButton.AutoSize=$true;$logButton.Enabled=$false;$resultBar.Controls.Add($logButton)
$logButton.Add_Click({if($script:logFolder -and (Test-Path -LiteralPath $script:logFolder -PathType Container)){Start-Process explorer.exe -ArgumentList ('"'+$script:logFolder+'"')}else{[void][Windows.Forms.MessageBox]::Show('No scan log folder available.')}})
function Update-ScanMethod([switch]$Assess){
 $quick=$scanChoice.SelectedIndex -eq 1
 $readyButton.Enabled=(!$script:busyOperation -and !$quick -and $null -ne $script:result -and !$script:scanProcess -and !$script:readinessRunning)
 $readyPage.Text='Scan Readiness'
 $readyHeader.Text=if($quick){'QUICK SCA | Runtime readiness not applicable. Review known malicious intelligence.'}else{'SCAN READINESS | Review repository-specific runtime and toolchain recommendations.'}
 $readyBar.Visible=!$quick;$readyGrid.Visible=!$quick;$actionText.Visible=!$quick
 $readyLayout.RowStyles[1].Height=if($quick){0}else{42}
 $readyLayout.RowStyles[4].Height=if($quick){0}else{30}
 $readyLayout.RowStyles[5].Height=if($quick){0}else{25}
 $scopeBox.Enabled=(!$quick -and $scopeBox.Items.Count -gt 1)
 if(!$script:result){return}
 foreach($key in @('Scan readiness','Readiness summary','Collection options')){[void]$script:sections.Remove($key)}
 if($quick){
  $script:progressState.Stage='Evaluating Quick SCA eligibility...';$options=@(Get-CollectionOptions $script:result);$script:sections['Collection options']=$options
  $eligible=@($options|Where-Object QuickSCA -eq 'Candidate - verify coverage').Count -gt 0
  $script:sections['Readiness summary']=@([pscustomobject]@{OverallStatus='Not Applicable - Quick SCA';VersionChecks=$false;QuickCandidate=$eligible})
  $readyNote.Text='Runtime readiness skipped. Review intelligence before scanning.'
  $evidenceLines=@($options|ForEach-Object {"$($_.Collector): $($_.QuickSCA) | $($_.LockEvidence)"})
  $views['Overview'].Text=$script:summary+"`r`n`r`nQUICK SCA EVIDENCE (coverage unverified)`r`n"+($evidenceLines -join "`r`n")
  if(!$evidenceLines.Count){$views['Overview'].AppendText('No recognized collector evidence in discovery results.')}
  $status.Text=if($eligible){'Quick SCA candidate: '+(($options|Where-Object QuickSCA -eq 'Candidate - verify coverage'|ForEach-Object Collector) -join ', ')+'. Coverage unverified.'}else{'Quick SCA requirements not met. No supported dependency files detected.'}
  if($script:busyOperation){$tabs.SelectedTab=$readyPage}elseif($eligible){try{$null=Get-ApprovedLauncher;if([string]::IsNullOrWhiteSpace((Get-ScanToken))){throw 'Token required'};$tabs.SelectedTab=$scanPage}catch{$tabs.SelectedTab=$configPage}}else{$tabs.SelectedTab=$readyPage}
 }else{$views['Overview'].Text=$script:summary;$tabs.SelectedTab=$readyPage;$status.Text='Review Full SCA readiness.';if($Assess){Invoke-ReadinessAssessment}}
}
$scanChoice.Add_SelectedIndexChanged({Update-ScanMethod -Assess})

# GitHub configuration: credentials never placed in environment or scan arguments.
$githubState=[hashtable]::Synchronized(@{})
$githubToken='';$githubNotice=@{};$githubPage=New-Object Windows.Forms.TabPage;$githubPage.Text='GitHub API Configuration';[void]$tabs.TabPages.Insert(2,$githubPage)
$ghLayout=New-Object Windows.Forms.FlowLayoutPanel;$ghLayout.Dock='Fill';$ghLayout.FlowDirection='TopDown';$ghLayout.WrapContents=$false;$ghLayout.AutoScroll=$true;$githubPage.Controls.Add($ghLayout)
$ghLabel=New-Object Windows.Forms.Label;$ghLabel.AutoSize=$true;$ghLabel.Text='Optional department-approved GitHub PAT (public read-only access).';$ghLayout.Controls.Add($ghLabel)
$ghToken=New-Object Windows.Forms.TextBox;$ghToken.Width=650;$ghToken.UseSystemPasswordChar=$true;$ghLayout.Controls.Add($ghToken)
$ghShow=New-Object Windows.Forms.CheckBox;$ghShow.Text='Show token';$ghShow.AutoSize=$true;$ghLayout.Controls.Add($ghShow);$ghShow.Add_CheckedChanged({$ghToken.UseSystemPasswordChar=!$ghShow.Checked})
$ghButtons=New-Object Windows.Forms.FlowLayoutPanel;$ghButtons.AutoSize=$true;$ghLayout.Controls.Add($ghButtons)
function New-GhButton($text){$b=New-Object Windows.Forms.Button;$b.Text=$text;$b.AutoSize=$true;$ghButtons.Controls.Add($b);return $b}
$ghTest=New-GhButton 'Test Connection';$ghClear=New-GhButton 'Clear Token';$ghRefresh=New-GhButton 'Refresh API Status';$ghSave=New-GhButton 'Save PAT';$ghLoad=New-GhButton 'Load PAT'
$ghStatus=New-Object Windows.Forms.Label;$ghStatus.AutoSize=$true;$ghStatus.MaximumSize=New-Object Drawing.Size(800,0);$ghStatus.Text='Unauthenticated mode. Enter a PAT and test connection to enable authentication.';$ghLayout.Controls.Add($ghStatus)
$ghUsage=New-Object Windows.Forms.TextBox;$ghUsage.Multiline=$true;$ghUsage.ReadOnly=$true;$ghUsage.Width=780;$ghUsage.Height=270;$ghUsage.ScrollBars='Vertical';$ghLayout.Controls.Add($ghUsage)
function Get-GitHubUsage {
 foreach($m in @('Unauthenticated','Authenticated')){foreach($r in @('core','search')){
  $b=$githubState["$m/$r"];$remaining='Unknown';$limit='Unknown';$used='Unknown';$reset='Unknown';$utc='Unknown';$wait='Unknown'
  if($b){$limit=$b.Limit;$remaining=$b.Remaining;$used=$limit-$remaining;$dt=[DateTimeOffset]::FromUnixTimeSeconds($b.Reset);$reset=$dt.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss zzz');$utc=$dt.ToString('u');$seconds=$b.Reset-[DateTimeOffset]::UtcNow.ToUnixTimeSeconds();$wait=if($seconds -gt 0){[TimeSpan]::FromSeconds($seconds).ToString()}else{'Reset elapsed; refresh to verify'} }
  [pscustomobject]@{Mode=$m;Resource=$r;Limit=$limit;Used=$used;Remaining=$remaining;ResetLocal=$reset;ResetUTC=$utc;TimeUntilReset=$wait;SessionRequests=[int]$githubState["$m/count"]}
 }}
}
function Show-GitHubLimitNotice {
 foreach($row in @(Get-GitHubUsage|Where-Object {$_.Remaining -eq 0 -and $_.TimeUntilReset -ne 'Reset elapsed; refresh to verify'})){
  $key=$row.Mode+'/'+$row.Resource+'/'+$row.ResetUTC;if($githubNotice.ContainsKey($key)){continue};$githubNotice[$key]=$true
  $msg="$($row.Mode) GitHub $($row.Resource) API allowance exhausted: $($row.Limit) requests, zero remaining.`r`nReset local: $($row.ResetLocal)`r`nReset UTC: $($row.ResetUTC)`r`nTime until reset: $($row.TimeUntilReset)`r`nUnauthenticated core allowance is normally 60/hour per public IP, shared across users. Search has a separate allowance. Wait for reset or configure a valid PAT. Affected checks are unavailable; OSV checks can continue. This is not a malware determination."
  [void][Windows.Forms.MessageBox]::Show($msg,'GitHub API rate limit','OK','Warning')
 }
}
function Update-GitHubDisplay {
 $lines=@(Get-GitHubUsage|ForEach-Object {"$($_.Mode) / $($_.Resource): $($_.Remaining) of $($_.Limit) remaining; used $($_.Used)`r`nReset: $($_.ResetLocal) | UTC: $($_.ResetUTC)`r`nTime until reset: $($_.TimeUntilReset)"})
 $ghUsage.Text=($lines -join "`r`n`r`n")+"`r`n`r`nSession requests: unauthenticated $([int]$githubState['Unauthenticated/count']); authenticated $([int]$githubState['Authenticated/count']). Includes failed attempts and status queries."
}
function Invoke-GitHubConnection([bool]$test){
 if($script:busyOperation -or $script:scanProcess){return}
 $script:githubToken=$ghToken.Text.Trim();$ghStatus.Text='Checking GitHub...';$githubPage.Refresh()
 try{
  if($test -and $githubToken){$identity=Invoke-IntelRequest 'https://api.github.com/user';$ghStatus.Text='PAT accepted. GitHub user: '+$identity.login}else{$ghStatus.Text=if($githubToken){'Authenticated API status refreshed.'}else{'Unauthenticated API reachable.'}}
  $null=Invoke-IntelRequest 'https://api.github.com/rate_limit'
  if($githubToken){try{$null=Invoke-IntelRequest 'https://api.github.com/rate_limit' -Anonymous}catch{$ghStatus.Text+="`r`nUnauthenticated allowance: $(Get-GitHubFailure $_)"}}
  if($test){
   $checks=@(@('Repository advisories','https://api.github.com/repos/tukaani-project/xz/security-advisories?per_page=1'),@('Global malware advisories','https://api.github.com/advisories?type=malware&per_page=1'),@('Issue search','https://api.github.com/search/issues?per_page=1&q=repo%3Atukaani-project%2Fxz%20is%3Aissue%20malware'),@('Pull request search','https://api.github.com/search/issues?per_page=1&q=repo%3Atukaani-project%2Fxz%20is%3Apull-request%20malware'))
   foreach($check in $checks){try{$null=Invoke-IntelRequest $check[1];$ghStatus.Text+="`r`n$($check[0]): Passed"}catch{$ghStatus.Text+="`r`n$($check[0]): $(Get-GitHubFailure $_)"}}
   if($githubToken){foreach($check in @($checks[2],$checks[3])){try{$null=Invoke-IntelRequest $check[1] -Anonymous;$ghStatus.Text+="`r`nUnauthenticated $($check[0]): Passed"}catch{$ghStatus.Text+="`r`nUnauthenticated $($check[0]): $(Get-GitHubFailure $_)"}}}
  }
 }catch{$ghStatus.Text=Get-GitHubFailure $_}
 Update-GitHubDisplay;Show-GitHubLimitNotice
}
$ghTest.Add_Click({Invoke-GitHubConnection $true});$ghRefresh.Add_Click({Invoke-GitHubConnection $false})
$ghToken.Add_TextChanged({if(!$script:busyOperation -and !$script:scanProcess){$script:githubToken=$ghToken.Text.Trim();foreach($k in @('Authenticated/core','Authenticated/search','Authenticated/block')){$githubState.Remove($k)};$ghStatus.Text='Credential changed. Test Connection recommended.'}})
$ghClear.Add_Click({if(!$script:busyOperation -and !$script:scanProcess){$ghToken.Clear();$ghStatus.Text='Unauthenticated mode.'}})
$ghSave.Add_Click({if($script:busyOperation -or $script:scanProcess -or !$githubToken){return};$d=New-Object Windows.Forms.SaveFileDialog;$d.Filter='JSON (*.json)|*.json';$d.FileName='ISO-GitHub.json';try{if($d.ShowDialog() -eq 'OK'){$sec=ConvertTo-SecureString $githubToken -AsPlainText -Force;try{@{TokenDPAPI=(ConvertFrom-SecureString $sec)}|ConvertTo-Json|Set-Content -LiteralPath $d.FileName -Encoding UTF8}finally{$sec.Dispose()}}}catch{$ghStatus.Text='Unable to save encrypted PAT.'}finally{$d.Dispose()}})
$ghLoad.Add_Click({if($script:busyOperation -or $script:scanProcess){return};$d=New-Object Windows.Forms.OpenFileDialog;$d.Filter='JSON (*.json)|*.json';try{if($d.ShowDialog() -eq 'OK'){$cfg=Get-Content -LiteralPath $d.FileName -Raw|ConvertFrom-Json;$sec=ConvertTo-SecureString $cfg.TokenDPAPI;try{$ghToken.Text=(New-Object System.Net.NetworkCredential('', $sec)).Password}finally{$sec.Dispose()};$ghShow.Checked=$false}}catch{$ghStatus.Text='Unable to load PAT for this Windows account.'}finally{$d.Dispose()}})
$ghTimer=New-Object Windows.Forms.Timer;$ghTimer.Interval=1000;$ghTimer.Add_Tick({$ghButtons.Enabled=(!$script:busyOperation -and !$script:scanProcess);$intelRefresh.Enabled=($ghButtons.Enabled -and $null -ne $script:result);$ghToken.ReadOnly=(!$ghButtons.Enabled);Update-ManualIncidentResearchButton;Update-GitHubDisplay});$ghTimer.Start();Update-GitHubDisplay


# Detailed intelligence review; all rows remain available in exports.
$intelPage=New-Object Windows.Forms.TabPage;$intelPage.Text='Malware Intelligence';[void]$tabs.TabPages.Insert(1,$intelPage)
$intelLayout=New-Object Windows.Forms.TableLayoutPanel;$intelLayout.Dock='Fill';$intelLayout.ColumnCount=1;$intelLayout.RowCount=3
foreach($h in @(65,88)){[void]$intelLayout.RowStyles.Add((New-Object Windows.Forms.RowStyle('Absolute',$h)))}
[void]$intelLayout.RowStyles.Add((New-Object Windows.Forms.RowStyle('Percent',100)));$intelPage.Controls.Add($intelLayout)
$intelOverview=New-Object Windows.Forms.Label;$intelOverview.Dock='Fill';$intelOverview.Text='Discover a repository to view intelligence.';$intelLayout.Controls.Add($intelOverview,0,0)
$intelTools=New-Object Windows.Forms.FlowLayoutPanel;$intelTools.Dock='Fill';$intelTools.WrapContents=$true;$intelTools.AutoScroll=$true;$intelLayout.Controls.Add($intelTools,0,1)
$intelFilter=New-Object Windows.Forms.ComboBox;$intelFilter.DropDownStyle='DropDownList';$intelFilter.Width=200;foreach($v in @('All results','Potential match','Reported malicious match','Unable to verify','No known match')){[void]$intelFilter.Items.Add($v)};$intelFilter.SelectedIndex=0;$intelTools.Controls.Add($intelFilter)
$intelQuery=New-Object Windows.Forms.TextBox;$intelQuery.Width=180;$intelTools.Controls.Add($intelQuery)
foreach($pair in @(@('Refresh Malware Intelligence','intelRefresh'),@('Open Advisory','intelOpen'),@('Copy Details','intelCopy'),@('Research public security incidents (Google)','intelResearch'))){$b=New-Object Windows.Forms.Button;$b.Text=$pair[0];$b.AutoSize=$true;$intelTools.Controls.Add($b);Set-Variable -Name $pair[1] -Value $b}
$intelGrid=New-Object Windows.Forms.DataGridView;$intelGrid.Dock='Fill';$intelGrid.ReadOnly=$true;$intelGrid.AllowUserToAddRows=$false;$intelGrid.AllowUserToDeleteRows=$false;$intelGrid.SelectionMode='FullRowSelect';$intelGrid.MultiSelect=$false;$intelGrid.AutoSizeColumnsMode='Fill';$intelGrid.AutoGenerateColumns=$false;$intelGrid.RowHeadersVisible=$false
foreach($def in @(@('Source',20),@('Subject',20),@('Status',15),@('Advisory',17),@('Severity',10),@('Authentication',12),@('Detail',28))){
 $c=if($def[0] -eq 'Advisory'){New-Object Windows.Forms.DataGridViewLinkColumn}else{New-Object Windows.Forms.DataGridViewTextBoxColumn};$c.Name=$def[0];$c.DataPropertyName=$def[0];$c.HeaderText=$def[0];$c.FillWeight=$def[1];$c.MinimumWidth=65;[void]$intelGrid.Columns.Add($c)
}
$intelSplit=New-Object Windows.Forms.SplitContainer;$intelSplit.Dock='Fill';$intelSplit.Orientation='Horizontal';$intelLayout.Controls.Add($intelSplit,0,2);$intelSplit.Panel1.Controls.Add($intelGrid)
$intelSplit.Add_SizeChanged({param($sender,$e) if(!$script:intelSplitInitialized -and $sender.Height -gt 200){$sender.SplitterDistance=[int]($sender.Height*0.65);$script:intelSplitInitialized=$true}})
$intelDetail=New-Object Windows.Forms.RichTextBox;$intelDetail.Dock='Fill';$intelDetail.ReadOnly=$true;$intelDetail.WordWrap=$true;$intelDetail.DetectUrls=$true;$intelSplit.Panel2.Controls.Add($intelDetail)
function Get-ManualIncidentResearchUrl {
 if(!$script:result -or !$script:sections -or $source.Text.Trim() -ne ([string]$script:intelInput).Trim() -or $ref.Text.Trim() -ne ([string]$script:intelRevision).Trim()){return}
 $row=$script:sections['Known malicious intelligence']|Where-Object {$_.Source -eq 'Public incident search (web)' -and $_.Status -eq 'Manual research suggested'}|Select-Object -First 1
 $uri=$null
 if($row -and [Uri]::TryCreate([string]$row.Reference,[UriKind]::Absolute,[ref]$uri) -and $uri.Scheme -eq 'https' -and $uri.Host -eq 'www.google.com' -and !$uri.UserInfo -and $uri.IsDefaultPort -and $uri.AbsolutePath -eq '/search' -and $uri.Query.StartsWith('?q=')){return [string]$row.Reference}
}
function Update-ManualIncidentResearchButton {
 $enabled=(!$script:busyOperation -and !$script:scanProcess -and [bool](Get-ManualIncidentResearchUrl))
 $intelResearch.Enabled=$enabled;$researchButton.Enabled=$enabled
}
function Open-ManualIncidentResearch {
 if($script:busyOperation -or $script:scanProcess){return}
 $url=Get-ManualIncidentResearchUrl
 if($url){Open-IntelReference $url}else{[void][Windows.Forms.MessageBox]::Show('Discover the current repository to obtain a valid Google search URL.')}
}
$intelResearch.Enabled=$false
$intelResearch.Add_Click({Open-ManualIncidentResearch})
$source.Add_TextChanged({Update-ManualIncidentResearchButton})
$ref.Add_TextChanged({Update-ManualIncidentResearchButton})
function Update-IntelDetails {
 $all=@(if($script:sections){$script:sections['Known malicious intelligence']|Where-Object {$_}});$hits=@($all|Where-Object {$_.Status -in @('Potential match','Reported malicious match')}).Count;$unknown=@($all|Where-Object Status -eq 'Unable to verify').Count
 $advisoryCount=@($all|Where-Object {$_.Source -eq 'GitHub repository advisories' -and $_.Status -eq 'Potential match'}).Count;$leadCount=@($all|Where-Object {$_.Source -eq 'Public incident search (GitHub)' -and $_.Status -eq 'Potential match'}).Count;$malwareCount=@($all|Where-Object {$_.Status -eq 'Reported malicious match' -or ($_.Source -eq 'GitHub global malware' -and $_.Status -eq 'Potential match')}).Count
 $intelOverview.Text="Repository advisories: $advisoryCount | Public incident leads: $leadCount | Malware advisory matches: $malwareCount | Unavailable: $unknown`r`nRepository advisories and public leads do not establish malware or applicability to the selected revision. Search box filters all fields. Google research is manual; results are not automatically assessed."
 $list=New-Object System.Collections.ArrayList
 foreach($r in $all){if($intelFilter.SelectedIndex -gt 0 -and $r.Status -ne $intelFilter.Text){continue};if($intelQuery.Text -and (($r.PSObject.Properties.Value -join ' ').IndexOf($intelQuery.Text,[StringComparison]::OrdinalIgnoreCase) -lt 0)){continue};[void]$list.Add($r)}
 $intelGrid.DataSource=$null;$intelDetail.Clear();if($list.Count){$intelGrid.DataSource=$list};$intelRefresh.Enabled=($null -ne $script:result -and !$script:busyOperation -and !$script:scanProcess);Update-ManualIncidentResearchButton
}
function Get-SelectedIntel {if($intelGrid.CurrentRow){return $intelGrid.CurrentRow.DataBoundItem}}
$intelGrid.Add_SelectionChanged({$r=Get-SelectedIntel;if($r){$intelDetail.Text=(@($r.PSObject.Properties|ForEach-Object {"$($_.Name): $($_.Value)"}) -join "`r`n")+"`r`nApplicability: verify affected version and revision; not established by repository-level match."}else{$intelDetail.Clear()}})
$intelFilter.Add_SelectedIndexChanged({Update-IntelDetails});$intelQuery.Add_TextChanged({Update-IntelDetails})
function Open-IntelReference($reference){if($reference -match '^https://(?:github\.com|osv\.dev|www\.google\.com|nvd\.nist\.gov)/[^\s]+$'){try{Start-Process $reference}catch{[void][Windows.Forms.MessageBox]::Show('Unable to open reference.')}}}
function Open-SelectedIntel { $r=Get-SelectedIntel;if($r){Open-IntelReference $r.Reference} }
$intelOpen.Add_Click({Open-SelectedIntel});$intelGrid.Add_CellContentClick({param($sender,$e) if($e.RowIndex -ge 0 -and $e.ColumnIndex -ge 0 -and $sender.Columns[$e.ColumnIndex].Name -eq 'Advisory'){ $r=$sender.Rows[$e.RowIndex].DataBoundItem;if($r.Advisory){Open-IntelReference $r.Reference}}})
$intelGrid.Add_CellDoubleClick({param($sender,$e) if($e.RowIndex -ge 0 -and $e.ColumnIndex -ge 0 -and $sender.Columns[$e.ColumnIndex].Name -ne 'Advisory'){Open-SelectedIntel}})
$intelDetail.Add_LinkClicked({param($sender,$e) $r=Get-SelectedIntel;if($r -and $r.Source -eq 'Public incident search (web)' -and $e.LinkText -like 'https://www.google.com/search?*'){Open-ManualIncidentResearch}else{Open-IntelReference $e.LinkText}})
$intelCopy.Add_Click({if($intelDetail.Text){[Windows.Forms.Clipboard]::SetText($intelDetail.Text)}})
$intelRefresh.Add_Click({
 if($script:busyOperation -or $script:scanProcess -or !$script:result){return}
 Start-DiscoveryActivity 'Refreshing malware intelligence...'
 try{$payload=Invoke-DiscoveryWorker $script:intelInput $script:intelRevision $script:scanRoot $script:intelCommit $script:result;$script:sections['Known malicious intelligence']=@($payload.Intel);$script:sections['GitHub API usage']=@(Get-GitHubUsage);Update-IntelPanel;Show-GitHubLimitNotice}
 catch{[void][Windows.Forms.MessageBox]::Show('Intelligence refresh failed. Previous results retained; check connectivity.','Malware Intelligence')}
 finally{Stop-DiscoveryActivity;Update-IntelDetails;$tabs.SelectedTab=$intelPage}
})
$intelRefresh.Enabled=$false
$intelTooltip=New-Object Windows.Forms.ToolTip;$intelTooltip.SetToolTip($readyButton,'Reassess local tools without downloading the repository or repeating malware intelligence checks.');$intelTooltip.SetToolTip($intelQuery,'Filter by source, severity, advisory ID, classification or other row text.')

function Enable-AssessmentGridSorting($grid){
 $grid.ShowCellToolTips=$true
 $grid.Add_DataBindingComplete({param($sender,$e) foreach($c in $sender.Columns){$c.SortMode='Programmatic'}})
 $grid.Add_ColumnHeaderMouseClick({param($sender,$e)
  if($e.ColumnIndex -lt 0 -or !$sender.DataSource){return}
  $column=$sender.Columns[$e.ColumnIndex];$property=$column.DataPropertyName;if(!$property){return}
  $descending=($column.HeaderCell.SortGlyphDirection -eq [Windows.Forms.SortOrder]::Ascending)
  $items=@($sender.DataSource | ForEach-Object {$_})
  $ordered=@($items | Sort-Object -Property @{Expression={ $v=$_.PSObject.Properties[$property].Value; $n=0.0; $d=[datetimeoffset]::MinValue; if($property -match 'date|published|updated|checkedutc|timestamp' -and [datetimeoffset]::TryParse([string]$v,[ref]$d)){return $d.UtcDateTime.Ticks};if([double]::TryParse([string]$v,[ref]$n)){return $n};return [string]$v }} -Descending:$descending)
  $list=New-Object System.Collections.ArrayList;foreach($item in $ordered){[void]$list.Add($item)}
  $sender.DataSource=$null;$sender.DataSource=$list
  foreach($c in $sender.Columns){$c.HeaderCell.SortGlyphDirection='None';if($c.DataPropertyName -eq $property){$c.HeaderCell.SortGlyphDirection=if($descending){'Descending'}else{'Ascending'}}}
 })
 $grid.Add_CellToolTipTextNeeded({param($sender,$e) if($e.RowIndex -ge 0 -and $e.ColumnIndex -ge 0){$e.ToolTipText=[string]$sender.Rows[$e.RowIndex].Cells[$e.ColumnIndex].Value}})
}

# Typography and spacing.
$uiBodyFont=$form.Font
$uiTabFont=New-Object Drawing.Font('Segoe UI',13,[Drawing.FontStyle]::Bold)
$uiHeaderFont=New-Object Drawing.Font('Segoe UI',11,[Drawing.FontStyle]::Bold)
function Set-AssessmentUiStyle($control){
 if($control -is [Windows.Forms.TabControl]){
  $control.Font=$uiTabFont
  $control.Padding=New-Object Drawing.Point(12,6)
 }else{$control.Font=$uiBodyFont}
 if($control -is [Windows.Forms.DataGridView]){
  if(!$control.Tag -or $control.Tag -ne 'SortingEnabled'){Enable-AssessmentGridSorting $control;$control.Tag='SortingEnabled'}
  $control.DefaultCellStyle.Font=$uiBodyFont
  $control.DefaultCellStyle.Padding=New-Object Windows.Forms.Padding(4,3,4,3)
  $control.ColumnHeadersDefaultCellStyle.Font=$uiHeaderFont
  $control.ColumnHeadersHeightSizeMode='AutoSize'
  $control.AutoSizeRowsMode='AllCells'
 }
 if($control -is [Windows.Forms.Button] -or $control -is [Windows.Forms.CheckBox] -or $control -is [Windows.Forms.ComboBox] -or $control -is [Windows.Forms.TextBox] -or $control -is [Windows.Forms.Label]){
  $control.Margin=New-Object Windows.Forms.Padding(4,4,4,4)
 }
 if($control -is [Windows.Forms.Button]){$control.MinimumSize=New-Object Drawing.Size(0,32)}
 foreach($child in $control.Controls){Set-AssessmentUiStyle $child}
}
Set-AssessmentUiStyle $form
# Also style detached pages and nested tabs retained for data binding.
foreach($page in @($resultTabs,$readyDetails)){Set-AssessmentUiStyle $page}
$readyHeader.Font=$uiHeaderFont;$intelHeader.Font=$uiHeaderFont
Update-ScanMethod
try{[void]$form.ShowDialog()}finally{$ghTimer.Stop();$ghTimer.Dispose();$ghToken.Clear();$script:githubToken='';$discoveryTimer.Stop();$discoveryTimer.Dispose();$spinnerTimer.Stop();$spinnerTimer.Dispose();$timer.Dispose();$tokenBox.Clear();$form.Dispose()}


