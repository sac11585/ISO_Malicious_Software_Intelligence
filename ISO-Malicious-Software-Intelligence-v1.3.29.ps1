#requires -Version 5.1
# API-only public repository intelligence. No repository code is executed.
param([switch]$SelfTest)
$script:engineSource = $null
$ErrorActionPreference='Stop'
$script:githubToken=''
$script:blobCache=@{}
function GitHubAuthHeaders($u,$token){
 if($u.Scheme -eq 'https' -and $u.Host -eq 'api.github.com' -and $u.Port -eq 443 -and !$u.UserInfo -and $token){return @{Authorization=('Bearer '+$token)}}
 return @{}
}
function Enc($s){[uri]::EscapeDataString([string]$s)}
function RateMessage($headers,$code,$body=''){
 $remaining=[string]$headers['X-RateLimit-Remaining'];$reset=[string]$headers['X-RateLimit-Reset'];$limit=[string]$headers['X-RateLimit-Limit'];$retry=[string]$headers['Retry-After'];$resource=[string]$headers['X-RateLimit-Resource']
 $when='Reset time unavailable';$epoch=0L
 if([long]::TryParse($reset,[ref]$epoch)){try{$when=[DateTimeOffset]::FromUnixTimeSeconds($epoch).ToLocalTime().ToString('yyyy-MM-dd h:mm:ss tt zzz')}catch{}}
 if($remaining -eq '0'){return "GitHub API rate limit exceeded (HTTP $code; resource: $resource; remaining: 0/$limit). Retry after $when (local time)."}
 if($code -eq 429 -or $retry -or $body -match '(?i)secondary rate limit|abuse detection|rate limit exceeded') {if($retry){return "GitHub API temporarily rate limited (HTTP $code). Retry-After: $retry (seconds or HTTP date)."};return "GitHub API temporarily rate limited (HTTP $code). Wait at least one minute before retrying; exact reset unavailable."}
 return "GitHub API access forbidden (HTTP $code); rate limiting not confirmed."
}
function CheckGitHubBudget {
 $r=Api 'https://api.github.com/rate_limit';$c=$r.resources.core
 if($null -eq $c -or $null -eq $c.remaining){throw 'GitHub rate limit response missing core allowance'}
 $when=[DateTimeOffset]::FromUnixTimeSeconds([long]$c.reset).ToLocalTime().ToString('yyyy-MM-dd h:mm:ss tt zzz')
 $authLabel=if($script:githubToken){'Authenticated'}else{'Unauthenticated'}
 $script:budget="$authLabel GitHub core API: $($c.remaining)/$($c.limit) remaining; resets $when (local time)."
 if($null -ne $status){$status.Text=$script:budget;$form.Refresh()}
 if([int]$c.remaining -eq 0){throw "GitHub API rate limit exceeded (pre-check; remaining: 0/$($c.limit)). Retry after $when (local time)."}
}
function RowColor($status){switch($status){'Registry version found'{'#DCFCE7'};'No known match'{'#F1F5F9'};'Risk indicator'{'#FEF3C7'};'No known detections'{'#F1F5F9'};'Suspicious detections'{'#FCE0E0'};'Reported malicious match'{'#FCE0E0'};'Potential match'{'#FCE0E0'};'Potential activity identified'{'#FCE0E0'};'Confirmed activity identified'{'#FCE0E0'};default{'#F1F5F9'}}}
function Api($url,$body=$null){
 if($null -ne $script:progressState -and $script:progressState.Cancel){throw 'Skipped: assessment cancelled or time limit reached'}

 if($null -ne $script:progressState){$script:progressState.Stage='Querying '+([uri]$url).Host+' | records: '+$script:rows.Count}
 $u=[uri]$url
 if($u.Scheme -ne 'https' -or ($u.Host -notin @('api.github.com','api.osv.dev','api.scorecard.dev','registry.npmjs.org','pypi.org','api.nuget.org','rubygems.org','crates.io')) -or $u.Port -ne 443 -or $u.UserInfo){throw 'Unapproved endpoint'}
 if($u.Host -eq 'api.github.com' -and $u.AbsolutePath -ne '/rate_limit' -and $u.AbsolutePath -notlike '/search/*' -and $script:coreBlocked){throw ('Skipped: '+$script:coreBlocked)}
 $p=@{Uri=$u;UseBasicParsing=$true;MaximumRedirection=0;TimeoutSec=25;Headers=@{'User-Agent'='ISO-Malicious-Intelligence/1.3.29';Accept='application/json'}}
 foreach($entry in (GitHubAuthHeaders $u $script:githubToken).GetEnumerator()){$p.Headers[$entry.Key]=$entry.Value}
 if($u.Host -eq 'api.github.com' -and $u.AbsolutePath -match '/git/blobs/[a-f0-9]{40}$' -and $script:blobCache.ContainsKey($url)){return $script:blobCache[$url]}
 if($null -ne $body){$p.Method='Post';$p.ContentType='application/json';$p.Body=ConvertTo-Json -InputObject $body -Depth 15 -Compress}
 try{$r=Invoke-WebRequest @p}catch{
  $resp=$_.Exception.Response
  if($u.Host -eq 'api.github.com' -and $resp -and [int]$resp.StatusCode -in @(403,429)){
   $message=RateMessage $resp.Headers ([int]$resp.StatusCode) ([string]$_.ErrorDetails.Message)
   if([string]$resp.Headers['X-RateLimit-Remaining'] -eq '0' -and [string]$resp.Headers['X-RateLimit-Resource'] -eq 'core'){$script:coreBlocked=$message}
   throw $message
  }
  if($u.Host -eq 'api.github.com'){
   if($resp -and [int]$resp.StatusCode -eq 401){throw 'GitHub authentication failed (HTTP 401). Check token validity and expiration.'}
   if($resp){$diagnostic='';if([int]$resp.StatusCode -eq 422){try{$err=ConvertFrom-Json -InputObject ([string]$_.ErrorDetails.Message);$diagnostic=(@($err.message)+@($err.errors|ForEach-Object {"$($_.resource) $($_.field) $($_.code) $($_.message)"})) -join '; ';$diagnostic=$diagnostic -replace '[\r\n]',' ';if($script:githubToken){$diagnostic=$diagnostic.Replace($script:githubToken,'[redacted]')};$diagnostic=$diagnostic -replace '(?i)(github_pat_|gh[pousr]_)[A-Za-z0-9_]+','[redacted]';if($diagnostic.Length -gt 600){$diagnostic=$diagnostic.Substring(0,600)}}catch{$diagnostic='Validation details unavailable'}};throw "GitHub API request failed (HTTP $([int]$resp.StatusCode)). $diagnostic"}
   throw 'GitHub API connection failed. Check network connectivity and TLS.'
  };throw
 }
 if($r.RawContentLength -gt 12000000){throw 'Response exceeds processing limit'}
 $result=ConvertFrom-Json -InputObject $r.Content
 if($u.Host -eq 'api.github.com' -and $u.AbsolutePath -match '/git/blobs/[a-f0-9]{40}$'){$script:blobCache[$url]=$result}
 $result
}
function Row($source,$subject,$status,$detail,$id='',$reference='',$aliases=@()){
 if($detail -match '^Skipped:'){$status='Skipped'}elseif($detail -match '^GitHub API (rate limit exceeded|temporarily rate limited)'){$status='Rate limit exceeded'}
 $script:rows.Add([pscustomobject]@{Source=$source;Subject=$subject;Status=$status;Detail=$detail;Advisory=$id;Aliases=@($aliases);Reference=$reference;UTC=[datetime]::UtcNow.ToString('o');DetectionReason=if($status -eq 'Reported malicious match'){'Active OSV MAL record or alias; exact query'}elseif($status -eq 'Potential match'){'Malware advisory or explicit incident wording; verify scope'}else{''}})
}
function Gap($subject,$detail,$status='Partial'){Row 'Assessment Limitation' $subject $status $detail}
function Candidate($eco,$name,$version,$path){
 $name=[string]$name;$version=[string]$version
 if($eco -eq 'PyPI'){$name=($name.ToLowerInvariant() -replace '[-_.]+','-')}
 if($name -notmatch '^[A-Za-z0-9@][A-Za-z0-9@._+:/-]{0,250}$' -or $version -notmatch '^v?\d[A-Za-z0-9.+!_-]{0,120}$'){Gap $path "Unresolved or unsupported dependency: $name $version";return}
 $key="$eco|$name|$version"
 if($script:deps.ContainsKey($key)){$d=$script:deps[$key];$d.EvidencePaths=@($d.EvidencePaths+@($path)|Select-Object -Unique);if($d.Context -eq 'Supplemental' -and (Context $path) -ne 'Supplemental'){$d.Context=Context $path;$d.Evidence=$path}}else{$script:deps[$key]=[pscustomobject]@{Ecosystem=$eco;Name=$name;Version=$version;Evidence=$path;Context=(Context $path);EvidencePaths=@($path)}}
}
# Dictionary JSON parser preserves empty npm root keys on Windows PowerShell 5.1.
function ReadLockJson($content){
 Add-Type -AssemblyName System.Web.Extensions
 $parser=New-Object System.Web.Script.Serialization.JavaScriptSerializer
 $parser.MaxJsonLength=2000000; $parser.RecursionLimit=128
 return ,($parser.DeserializeObject($content))
}
function Context($path){
 if($path -match '(?i)(^|/)(fixtures|testdata|samples|examples|docs|supplemental)(/|$)'){return 'Supplemental'}
 if($path -match '(?i)(^|/)(test|tests|testing)(/|$)|requirements-dev'){return 'Development/test'}
 return 'Project or unknown'
}
function ParsePythonDeclaration($value,$path){
 if($value -match '^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(.*?)\s*$'){
 $n=$Matches[1];$r=$Matches[2];if($r -match '^==([\w.+!-]+)$'){Candidate PyPI $n $Matches[1] $path}else{RangeCandidate PyPI $n $r $path;Gap $path "Unresolved Python declaration: $value"}
 }else{Gap $path "Unsupported Python declaration: $value"}
}
function ParsePyproject($path,$content){
 # Limited literal PEP 621 and build-system arrays; never evaluate TOML or code.
 $section='';$pending=$false;$count=0
  foreach($line in ($content -split '\r?\n')){
 if($line -match '^\s*\[([^\]]+)\]\s*(?:#.*)?$'){$section=$Matches[1];$pending=$false;continue}
 if(!$pending){
 if(($section -eq 'project' -and $line -match '^\s*dependencies\s*=\s*\[(.*)$') -or ($section -eq 'build-system' -and $line -match '^\s*requires\s*=\s*\[(.*)$') -or ($section -in @('project.optional-dependencies','dependency-groups') -and $line -match '^\s*[\w.-]+\s*=\s*\[(.*)$')){$line=$Matches[1];$pending=$true}else{continue}}
 $pattern='"([^"\\]*)"|''([^'']*)'''
 foreach($match in [regex]::Matches($line,$pattern)){$value=if($match.Groups[1].Success){$match.Groups[1].Value}else{$match.Groups[2].Value};ParsePythonDeclaration $value $path;$count++}
 $rest=[regex]::Replace($line,$pattern,'') -replace '#.*$','';if($rest -match '\]'){$pending=$false};if($rest -match '[^\s,\]]'){Gap $path 'Unsupported TOML array syntax'}
 }
 Gap $path "Limited static pyproject extraction ($count declarations); dynamic metadata, Poetry tables, complex TOML and resolved versions not fully assessed"
}
# Read npm v1 nested dependency records as data only; never follow resolved URLs.
function ParseNpmV1($nodes,$path,[int]$depth=0){
 if($depth -ge 60){Gap $path 'npm v1 nesting limit reached';return}
 if($nodes -isnot [System.Collections.IDictionary]){Gap $path 'Invalid npm v1 dependency map';return}
 foreach($name in $nodes.Keys){
  $v=$nodes[$name]
  if($v -isnot [System.Collections.IDictionary]){Gap $path 'Invalid npm v1 dependency entry';continue}
  if($v['link'] -or ($v['resolved'] -and $v['resolved'] -notmatch '^https://registry\.npmjs\.org/') -or $v['version'] -notmatch '^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$'){
   Gap $path "External or unresolved npm v1 package: $name"
  }else{Candidate npm $name $v['version'] $path}
  if($v.ContainsKey('dependencies')){ParseNpmV1 $v['dependencies'] $path ($depth+1)}
 }
}
# Static Java declarations only; never load external XML or evaluate build scripts.
function JavaDeclaration($name,$version,$path){
 if($name -notmatch '^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$'){Gap $path 'Unresolved Java package identity';return}
 if($version -cmatch '^\d[A-Za-z0-9._-]{0,120}$' -and $version -notmatch '(?i)(SNAPSHOT|LATEST|RELEASE)$'){Candidate Maven $name $version $path}
 else{RangeCandidate Maven $name ([string]$version) $path;Gap $path "Unresolved Java declaration: $name $version"}
}
function PomValue($node,$name){$n=$node.SelectSingleNode("./*[local-name()='$name']");if($n){return $n.InnerText.Trim()};return ''}
function ReadPomXml($content){
 $settings=New-Object System.Xml.XmlReaderSettings;$settings.DtdProcessing=[System.Xml.DtdProcessing]::Prohibit;$settings.XmlResolver=$null;$settings.MaxCharactersInDocument=2000000
 $sr=New-Object System.IO.StringReader($content);$reader=$null
 try{$reader=[System.Xml.XmlReader]::Create($sr,$settings);$doc=New-Object System.Xml.XmlDocument;$doc.XmlResolver=$null;$doc.Load($reader)}finally{if($reader){$reader.Dispose()};$sr.Dispose()}
 $root=$doc.DocumentElement;if($root.LocalName -ne 'project'){throw 'Invalid Maven project XML'}
 return $root
}
function ResolvePomProperty($value,$props){
 $v=[string]$value
 for($i=0;$i -lt 12;$i++){
  if($v -notmatch '\$\{([^}]+)\}'){break}
  $key=$Matches[1];if(!$props.ContainsKey($key)){break}
  $next=$v.Replace('${'+$key+'}',[string]$props[$key]);if($next -eq $v){break};$v=$next
 };return $v
}
function GetCentralPom($g,$a,$v){
 foreach($part in @($g,$a,$v)){if($part -cnotmatch '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,150}$' -or $part.Contains('..') -or $part -match '(?i)(SNAPSHOT|LATEST|RELEASE)$'){throw 'Nonliteral Maven coordinate'}}
 $key="$g`:$a`:$v";if($script:pomCache.ContainsKey($key)){return $script:pomCache[$key]}
 if($script:pomCache.Count -ge 64){throw 'Maven metadata request limit reached'}
 if($script:progressState -and $script:progressState.Cancel){throw 'Assessment cancelled'}
 $script:pomCache[$key]=$null
 $url='https://repo.maven.apache.org/maven2/'+$g.Replace('.','/')+'/'+$a+'/'+$v+'/'+$a+'-'+$v+'.pom'
 $r=Invoke-WebRequest -Uri $url -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 15 -Headers @{'User-Agent'='ISO-Malicious-Intelligence/1.3.29';Accept='application/xml,text/xml'}
 if($r.RawContentLength -gt 2000000){throw 'Maven metadata exceeds limit'}
 $root=ReadPomXml ([string]$r.Content)
 if((PomValue $root 'artifactId') -cne $a){throw 'Maven metadata identity mismatch'}
 $rg=PomValue $root 'groupId';$rv=PomValue $root 'version';$parent=$root.SelectSingleNode("./*[local-name()='parent']")
 if(!$rg -and $parent){$rg=PomValue $parent 'groupId'};if(!$rv -and $parent){$rv=PomValue $parent 'version'}
 if($rg -cne $g -or $rv -cne $v){throw 'Maven metadata identity mismatch'}
 $script:pomCache[$key]=$root;return $root
}
function PomModel($root,$path,$depth=0,$seen=@(),$allowParent=$true){
 $props=@{};$managed=@{};$plugins=@{};$complete=$true
 $parent=$root.SelectSingleNode("./*[local-name()='parent']")
 if($parent){
  $g=PomValue $parent 'groupId';$a=PomValue $parent 'artifactId';$v=PomValue $parent 'version';$key="$g`:$a`:$v"
  $relative=$parent.SelectSingleNode("./*[local-name()='relativePath']")
  if($depth -ge 6){$complete=$false;Gap $path "Parent POM depth limit: $key"}
  elseif($key -in $seen){$complete=$false;Gap $path "Parent POM cycle: $key"}
  elseif(!$allowParent){$complete=$false;Gap $path "Parent POM resolution disabled: $key"}
  else{
   if($depth -eq 0 -and (!$relative -or $relative.InnerText.Trim())){Gap $path 'Local parent not evaluated; Central metadata used only as a candidate'}
   try{$pr=GetCentralPom $g $a $v;if(!$pr){throw 'Cached metadata unavailable'};Row 'Maven metadata' $key 'Information' 'Parent POM metadata retrieved or cached';$pm=PomModel $pr $path ($depth+1) (@($seen)+$key);$props=$pm.Props.Clone();$managed=$pm.Managed.Clone();$plugins=$pm.Plugins.Clone();$complete=$pm.Complete}catch{$complete=$false;Gap $path ("Parent POM metadata incomplete: $key ("+$_.Exception.Message+')')}
  }
 }
 $pn=$root.SelectSingleNode("./*[local-name()='properties']");if($pn){foreach($n in $pn.ChildNodes){if($n.NodeType -eq 'Element'){$props[$n.LocalName]=$n.InnerText.Trim()}}}
 foreach($field in @('groupId','artifactId','version')){$val=PomValue $root $field;if(!$val -and $parent){$val=PomValue $parent $field};$props['project.'+$field]=$val;$props['pom.'+$field]=$val}
 # Imported BOM properties are isolated; local managed declarations override imports.
 $nodes=$root.SelectNodes("./*[local-name()='dependencyManagement']/*[local-name()='dependencies']/*[local-name()='dependency']")
 $imports=@{}
 foreach($n in $nodes){if((PomValue $n 'scope') -eq 'import' -and (PomValue $n 'type') -eq 'pom'){
  $g=ResolvePomProperty (PomValue $n 'groupId') $props;$a=ResolvePomProperty (PomValue $n 'artifactId') $props;$v=ResolvePomProperty (PomValue $n 'version') $props;$key="$g`:$a`:$v"
  try{if($depth -ge 6 -or $key -in $seen){throw 'BOM recursion limit'};$br=GetCentralPom $g $a $v;if(!$br){throw 'Cached metadata unavailable'};$bm=PomModel $br $path ($depth+1) (@($seen)+$key);Row 'Maven metadata' $key 'Information' 'Imported BOM metadata retrieved or cached';if(!$bm.Complete){$complete=$false};foreach($k in $bm.Managed.Keys){if(!$imports.ContainsKey($k)){$imports[$k]=ResolvePomProperty $bm.Managed[$k] $bm.Props}}}catch{$complete=$false;Gap $path ("Imported BOM metadata incomplete: $key ("+$_.Exception.Message+')')}
 }}
 foreach($k in $imports.Keys){$managed[$k]=$imports[$k]}
 foreach($n in $nodes){if((PomValue $n 'scope') -eq 'import'){continue};if((PomValue $n 'classifier') -or (PomValue $n 'type') -notin @('','jar')){continue};$g=PomValue $n 'groupId';$a=PomValue $n 'artifactId';$managed[($g+':'+$a)]=PomValue $n 'version'}
 foreach($n in $root.SelectNodes("./*[local-name()='build']/*[local-name()='pluginManagement']/*[local-name()='plugins']/*[local-name()='plugin']")){$g=PomValue $n 'groupId';if(!$g){$g='org.apache.maven.plugins'};$plugins[($g+':'+(PomValue $n 'artifactId'))]=PomValue $n 'version'}
 if($root.SelectSingleNode("./*[local-name()='profiles']")){$complete=$false;Gap $path 'Maven profiles not evaluated'}
 return @{Props=$props;Managed=$managed;Plugins=$plugins;Complete=$complete}
}
function ParsePom($path,$content){
 $root=ReadPomXml $content;$model=PomModel $root $path
 foreach($n in $root.SelectNodes("./*[local-name()='dependencies']/*[local-name()='dependency'] | ./*[local-name()='build']/*[local-name()='plugins']/*[local-name()='plugin']")){
  $g=ResolvePomProperty (PomValue $n 'groupId') $model.Props;$a=ResolvePomProperty (PomValue $n 'artifactId') $model.Props;$v=PomValue $n 'version'
  if(!$g -and $n.LocalName -eq 'plugin'){$g='org.apache.maven.plugins'};$name=$g+':'+$a;$evidence=$path
  if(!$v){$map=if($n.LocalName -eq 'plugin'){$model.Plugins}else{$model.Managed};if($map.ContainsKey($name) -and !(PomValue $n 'classifier') -and (PomValue $n 'type') -in @('','jar')){$v=$map[$name];$resolved=ResolvePomProperty $v $model.Props;if($resolved -match '^[0-9][A-Za-z0-9._-]{0,120}$' -and $resolved -notmatch '(?i)(SNAPSHOT|LATEST|RELEASE)$'){Row 'Maven metadata' $name 'Information' ("Static managed version candidate: $resolved; effective build not verified; model complete: $($model.Complete)") '' 'https://repo.maven.apache.org/maven2/';RangeCandidate Maven $name '' $path;Gap $path "Managed version candidate only: $name $resolved"}}}
  $v=ResolvePomProperty $v $model.Props
  if(!$v -or !(PomValue $n 'version')){if($v){$evidence='supplemental/Maven Central managed candidate'}}
  JavaDeclaration $name $v $evidence
 }
 Gap $path 'Limited Maven static model; local parents, profiles, plugin dependencies and transitive resolution not fully evaluated; managed versions are metadata estimates, not effective build verification'
}
function MaskGradleText([string]$content){
 $pattern=@'
(?s)/\*.*?\*/|""".*?"""|\x27\x27\x27.*?\x27\x27\x27|//[^\r\n]*|"(?:\\.|[^"\\\r\n])*"|\x27(?:\\.|[^\x27\\\r\n])*\x27|/\*|"""|\x27\x27\x27|\$/|/|"|\x27
'@
 return [Text.RegularExpressions.Regex]::Replace($content,$pattern.Trim(),[Text.RegularExpressions.MatchEvaluator]{param($m)
  $v=$m.Value
  if($v -in @('/*','"""',"'''",'$/','/','"',"'")){throw 'Unsupported or unterminated Gradle lexical construct'}
  if($v.StartsWith('/*') -or $v.StartsWith('//') -or $v.StartsWith('"""') -or $v.StartsWith("'''")){return ($v -replace '[^\r\n]',' ')}
  return $v
 },[Text.RegularExpressions.RegexOptions]::None,[TimeSpan]::FromSeconds(3))
}

function ParseGradle($path,$content){
 # Literal assignments only; candidates are supplemental, never evaluated.
 $count=0;$props=@{};$ambiguous=@{}
 try{$content=MaskGradleText $content}catch{Gap $path 'Gradle extraction skipped: unsupported or unterminated lexical construct' 'Skipped';return}
 foreach($line in ($content -split '\r?\n')){
  if($line -match '^\s*(?:(?:def|val|var)\s+|ext\.)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*["'']([0-9][A-Za-z0-9._-]{0,120})["'']\s*;?\s*(?://.*)?$'){
   $k=$Matches[1];$v=$Matches[2];if($props.ContainsKey($k)){$ambiguous[$k]=$true}else{$props[$k]=$v}
  }elseif($line -match '^\s*(?:(?:def|val|var)\s+|ext\.)?([A-Za-z_][A-Za-z0-9_]*)\s*='){$ambiguous[$Matches[1]]=$true}
 }
 foreach($line in ($content -split '\r?\n')){
  if($line -match '^\s*(?:implementation|api|compileOnly|runtimeOnly|testImplementation|testRuntimeOnly|annotationProcessor|classpath|kapt)\s*\(?\s*(["''])([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):([^"'']+)\1\s*\)?\s*(?://.*)?$'){
   $quote=$Matches[1];$name=$Matches[2]+':'+$Matches[3];$v=$Matches[4];JavaDeclaration $name $v $path;$count++
   if($quote -eq '"' -and $v -cmatch '^\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))$'){
    $k=if($Matches[1]){$Matches[1]}else{$Matches[2]};if($props.ContainsKey($k) -and !$ambiguous.ContainsKey($k) -and $props[$k] -notmatch '(?i)(SNAPSHOT|LATEST|RELEASE)$'){
     Candidate Maven $name $props[$k] 'supplemental/Gradle literal property candidate';Row 'Gradle metadata' $name 'Information' "Static property version candidate: $($props[$k]); effective build not verified"
    }
   }
  }
 }
 Gap $path "Limited Gradle literal extraction ($count declarations); scope, property overrides, catalogs, platforms, custom configurations and transitive resolution not fully interpreted"
}

function ParseManifest($path,$content){
 $leaf=($path -split '/')[-1]
 if($leaf -match '(?i)(?:^|[.-])schema(?:[.-]|$)' -and $leaf -match '\.json$'){Row 'Scope' $path 'Information' 'Schema definition; not a dependency inventory';return}
 switch -Regex ($leaf){
 '^pom\.xml$' {ParsePom $path $content;break}
 '^build\.gradle(?:\.kts)?$' {ParseGradle $path $content;break}
 '^pyproject\.toml$' {ParsePyproject $path $content;break}
 '^requirements.*\.txt$' {foreach($line in ($content -split '\r?\n')){if($line -match '^\s*([\w.-]+)\s*==\s*([\w.+!-]+)\s*(?:#.*)?$'){Candidate PyPI $Matches[1] $Matches[2] $path}elseif($line.Trim() -and !$line.Trim().StartsWith('#')){if($line -match '^\s*([\w.-]+)\s*((?:[<>=!~].*)?)$'){RangeCandidate PyPI $Matches[1] $Matches[2] $path};Gap $path ("Exact installed version not determined for: "+$line.Trim())}};break}
 '^(package-lock|npm-shrinkwrap)\.json$' {$j=ReadLockJson $content;if($j['lockfileVersion'] -eq 1){if($j.ContainsKey('dependencies')){ParseNpmV1 $j['dependencies'] $path}else{Gap $path 'npm v1 dependency map missing'};break};if($j['lockfileVersion'] -notin @(2,3) -or !$j['packages']){Gap $path 'Unsupported npm lockfile format or missing packages map';break};foreach($key in $j['packages'].Keys){if($key -match '(?:^|/)node_modules/((?:@[^/]+/)?[^/]+)$'){$n=$Matches[1];$v=$j['packages'][$key];if($v['link'] -or ($v['resolved'] -and $v['resolved'] -notmatch '^https://registry\.npmjs\.org/')){Gap $path "External or linked npm package: $n"}else{if($v['name']){$n=$v['name']};Candidate npm $n $v['version'] $path}}elseif($key){Gap $path "Non-registry lock entry: $key"}};break}
 '^package\.json$' {$j=ConvertFrom-Json $content;foreach($k in @('dependencies','devDependencies','optionalDependencies','peerDependencies')){if($j.$k){foreach($p in $j.$k.PSObject.Properties){if($p.Value -match '^v?\d[A-Za-z0-9.+!_-]*$'){Candidate npm $p.Name $p.Value $path}else{RangeCandidate npm $p.Name $p.Value $path;Gap $path ("Unresolved npm declaration: "+$p.Name+" "+$p.Value)}}}};break}
 '^packages\.lock\.json$' {$j=ConvertFrom-Json $content;foreach($f in $j.dependencies.PSObject.Properties){foreach($p in $f.Value.PSObject.Properties){if($p.Value.type -ne 'Project'){Candidate NuGet $p.Name $p.Value.resolved $path}}};break}
 '^composer\.lock$' {$j=ConvertFrom-Json $content;foreach($p in @($j.packages)+@($j.'packages-dev')){if($p){Candidate Packagist $p.name $p.version $path}};break}
 '^Pipfile\.lock$' {$j=ConvertFrom-Json $content;foreach($k in @('default','develop')){if($j.$k){foreach($p in $j.$k.PSObject.Properties){if($p.Value.version -match '^==(.+)$'){Candidate PyPI $p.Name $Matches[1] $path}else{Gap $path 'Non-exact Pipfile dependency'}}}};break}
 '^(Cargo|poetry|uv)\.lock$' {$eco=if($leaf -eq 'Cargo.lock'){'crates.io'}else{'PyPI'};foreach($block in ($content -split '(?m)^\[\[package\]\]\s*$' | Select-Object -Skip 1)){if($block -match '(?m)^name\s*=\s*"([^"\r\n]+)"'){$n=$Matches[1];if($block -match '(?m)^version\s*=\s*"([^"\r\n]+)"'){Candidate $eco $n $Matches[1] $path}else{Gap $path 'Missing version'}}};Gap $path 'Limited TOML extraction; source identity and nested metadata not fully validated';break}
 '^go\.sum$' {foreach($line in ($content -split '\r?\n')){if($line -match '^(\S+)\s+(v\S+?)(?:/go\.mod)?\s+h1:'){Candidate Go $Matches[1] $Matches[2] $path}};Gap $path 'go.sum may contain modules not selected by the build';break}
 '^gradle\.lockfile$' {foreach($line in ($content -split '\r?\n')){if($line -match '^([^:#=]+):([^:=]+):([^=]+)='){Candidate Maven ($Matches[1]+':'+$Matches[2]) $Matches[3] $path}};break}
 '^Gemfile\.lock$' {foreach($line in ($content -split '\r?\n')){if($line -match '^    ([\w.-]+) \(([^ ,)]+)\)$'){Candidate RubyGems $Matches[1] $Matches[2] $path}};Gap $path 'Gem source and platform selection not fully validated';break}
 '^Dockerfile$' {foreach($line in ($content -split '\r?\n')){if($line -match '^\s*FROM\s+(.+)$'){Row 'Container reference' $path 'Information' $Matches[1]}};Gap $path 'Container image contents and packages installed by Dockerfile RUN instructions were not scanned. Declared SHA-256 image digests may be used for manual VirusTotal research.';break}
 '(sbom|cyclonedx|spdx|bom).*\.json$' {ParseSbom $path $content;break}
 default {Gap $path 'Manifest recognized but parser not implemented in v1.3.29' 'Not supported'}
 }
}
function IsMal($a){$a.id -like 'MAL-*' -or @($a.aliases|Where-Object {$_ -like 'MAL-*'}).Count -gt 0}
function Incident($s){[string]$s -match '(?i)\b(?:malware|backdoor|malicious code|malicious payload)\s+(?:was|were|has been|had been)\s+(?:inserted|introduced|embedded|injected|published|distributed)|\b(?:release|package|maintainer account|repository)\s+(?:was|were|has been|had been)\s+compromised\b|\b(?:published|distributed)\s+(?:a |the )?malicious (?:package|release)\b'}
function RangeCandidate($eco,$name,$range,$path){
 if($eco -eq 'PyPI'){$name=$name.ToLowerInvariant() -replace '[-_.]+','-'}
 if($name -notmatch '^[A-Za-z0-9@][A-Za-z0-9@._+:/-]{0,250}$'){Gap $path 'Unsupported package identity';return}
 $script:ranges["$eco|$name|$range"]=[pscustomobject]@{Ecosystem=$eco;Name=$name;Range=$range;Evidence=$path;Context=(Context $path);EvidencePaths=@($path)}
}
# Conservative numeric-only range exclusion. Unknown syntax never rules out a match.
function RangeAllows($range,$version){
 if($range -notmatch '^\s*(>=|<=|>|<|==)\s*(\d+(?:\.\d+){0,3})\s*$'){return $true}
 $op=$Matches[1];$bound=$Matches[2]
 if($version -notmatch '^\d+(?:\.\d+){0,3}$'){return $true}
 try{$a=[version]((($version.Split('.')+@('0','0','0'))[0..3])-join '.');$b=[version]((($bound.Split('.')+@('0','0','0'))[0..3])-join '.');switch($op){'>=' {return $a -ge $b};'<=' {return $a -le $b};'>' {return $a -gt $b};'<' {return $a -lt $b};'==' {return $a -eq $b}}}catch{return $true}
 return $true
}
function CheckRange($d){
 $subject="$($d.Ecosystem):$($d.Name) $($d.Range)"
 try{$r=Api 'https://api.osv.dev/v1/query' @{package=@{ecosystem=$d.Ecosystem;name=$d.Name}};$found=0
 foreach($a in @($r.vulns|Where-Object {$_})){if($a.withdrawn -or !(IsMal $a)){continue};$possible=$false
 foreach($af in @($a.affected|Where-Object {$_.package.name -ieq $d.Name -and $_.package.ecosystem -eq $d.Ecosystem})){
 if($af.ranges -or !$af.versions -or $d.Ecosystem -ne 'PyPI'){$possible=$true}else{foreach($v in $af.versions){if(RangeAllows $d.Range $v){$possible=$true}}}}
 if($possible){$found++;Row 'OSV / OpenSSF' $subject 'Potential match' ('Package-level malware record; resolved version unknown: '+$a.summary) $a.id ('https://osv.dev/vulnerability/'+$a.id)}}
 if(!$found){Row 'OSV / OpenSSF' $subject 'Information' 'No applicable explicit malware record identified in returned package-level data; version unresolved'}
 if($r.next_page_token){Gap $subject 'Package-level results paginated; further results not checked'}
 }catch{Row 'OSV / OpenSSF' $subject 'Unavailable' $_.Exception.Message}
}
function ParseSbom($path,$content){
 $j=ConvertFrom-Json $content
 if($j.bomFormat -eq 'CycloneDX'){$nodes=@($j.components);while($nodes.Count){$next=@();foreach($c in $nodes){if($c.components){$next+=@($c.components)};SbomPurl $c.purl $path};$nodes=$next}}
 elseif($j.spdxVersion -like 'SPDX-2.*'){foreach($c in $j.packages){$refs=@($c.externalRefs|Where-Object {$_.referenceType -eq 'purl'});if(!$refs.Count){Gap $path ('SPDX package without purl: '+$c.name)};foreach($r in $refs){SbomPurl $r.referenceLocator $path}}}
 else{Gap $path 'Unsupported SBOM format' 'Not supported';return}
 Gap $path 'SBOM inventory is publisher supplied; completeness and build correspondence not verified'
}
function SbomPurl($purl,$path){
 if($purl -notmatch '^pkg:([^/]+)/([^@?#]+)@([^?#]+)(?:[?#].*)?$'){Gap $path 'Missing or unsupported versioned package URL';return}
 $type=$Matches[1];$name=[uri]::UnescapeDataString($Matches[2]);$v=[uri]::UnescapeDataString($Matches[3]);$map=@{pypi='PyPI';npm='npm';nuget='NuGet';maven='Maven';gem='RubyGems';golang='Go';cargo='crates.io';composer='Packagist'}
 if(!$map.ContainsKey($type)){Gap $path "Unsupported purl type: $type";return};if($type -eq 'maven'){$name=$name -replace '/',':'};Candidate $map[$type] $name $v $path
}
function SbomDownloadUri($value){
 $u=$null
 if(![uri]::TryCreate([string]$value,[UriKind]::Absolute,[ref]$u)){throw 'SBOM HTTP 302: destination is not a valid absolute URI; hostname unavailable.'}
 $approved=@('objects.githubusercontent.com','release-assets.githubusercontent.com','github-production-repository-file-5c1aeb.s3.amazonaws.com','api.github.com','dgpproduction.blob.core.windows.net')
 $hostName=[string]$u.Host
 # Report only a bounded DNS hostname, never URL paths, queries or credentials.
 $safeHost='[unavailable or non-DNS hostname]'
 if($hostName.Length -le 253 -and $hostName -match '^[A-Za-z0-9.-]+$' -and $u.HostNameType -eq [UriHostNameType]::Dns){$safeHost=$hostName}
 $https=($u.Scheme -eq 'https');$hostApproved=($hostName -in $approved)
 $reasons=@()
 if(!$https){$reasons+='HTTPS required'}
 if($u.Port -ne 443){$reasons+='port 443 required'}
 if($u.UserInfo){$reasons+='embedded credentials prohibited'}
 if($u.Fragment){$reasons+='URL fragment prohibited'}
 if(!$hostApproved){$reasons+='hostname not approved'}
 if($reasons.Count){throw ('SBOM HTTP 302: destination rejected; hostname: '+$safeHost+'; HTTPS: '+$https+'; approved hostname: '+$hostApproved+'; reason: '+($reasons -join ', ')+'. Technical review required.')}
 return $u
}
function ImportGraphSbom($doc,$identity){
 if($doc.sbom){$doc=$doc.sbom}
 if($doc.spdxVersion -notlike 'SPDX-2.*' -or !$doc.PSObject.Properties['packages']){throw 'Unexpected SBOM format'}
 $before=$script:deps.Count;$path='supplemental/GitHub dependency graph SBOM';$roots=@($doc.relationships|Where-Object {$_.relationshipType -eq 'DESCRIBES' -and $_.spdxElementId -eq $doc.SPDXID}|ForEach-Object {$_.relatedSpdxElement})
 $count=0;$limited=0
 foreach($pkg in @($doc.packages|Where-Object {$_})){
  if($pkg.SPDXID -in $roots -or $pkg.SPDXID -eq 'SPDXRef-Repository'){continue}
  if($count -ge 2000){Gap $path 'SBOM package processing limit reached';break};$count++
  $refs=@($pkg.externalRefs|Where-Object {$_.referenceType -eq 'purl'})
  if(!$refs.Count){Gap $path 'SBOM package lacks a package identifier';$limited++;continue}
   $prior=$script:rows.Count
  foreach($r in $refs){SbomPurl $r.referenceLocator $path}
  if($script:rows.Count -gt $prior){$limited++}
 }
 $script:graphStats=@{Reviewed=$count;Additional=($script:deps.Count-$before);Limited=$limited}
 Row 'GitHub dependency graph SBOM' $identity 'Information' "Additional unique package versions identified: $($script:deps.Count-$before); SBOM package entries reviewed: $count. Entries with identification limitations: $limited. Supplemental only; exact revision and completeness not verified."
}
function SbomHttp($url,$headers,$timeout,$stage,$limit=12000000){
 $req=[Net.HttpWebRequest]::Create([uri]$url)
 $req.Method='GET';$req.AllowAutoRedirect=$false;$req.Timeout=$timeout*1000;$req.ReadWriteTimeout=$timeout*1000;$req.Credentials=$null;$req.UseDefaultCredentials=$false
 $req.UserAgent=$headers['User-Agent'];$req.Accept=$headers['Accept']
 foreach($key in @('Authorization','X-GitHub-Api-Version')){if($headers[$key]){$req.Headers[$key]=$headers[$key]}}
 $resp=$null;$stream=$null;$mem=$null;$watch=[Diagnostics.Stopwatch]::StartNew()
 try{
  try{$resp=$req.GetResponse()}catch [Net.WebException]{if($_.Exception.Response){$resp=$_.Exception.Response}else{throw ('SBOM '+$stage+' transport failure: '+$_.Exception.Status)}}
  $code=[int]$resp.StatusCode;$rh=$resp.Headers;$body=''
  if($code -in @(200,201)){
   if($resp.ContentLength -gt $limit){throw ('SBOM '+$stage+' response exceeds size limit')}
   $stream=$resp.GetResponseStream();$mem=New-Object IO.MemoryStream;$buf=New-Object byte[] 8192
   while(($n=$stream.Read($buf,0,$buf.Length)) -gt 0){
    if($mem.Length+$n -gt $limit -or $watch.Elapsed.TotalSeconds -gt $timeout -or ($script:progressState -and $script:progressState.Cancel)){throw ('SBOM '+$stage+' response processing limit reached')}
    $mem.Write($buf,0,$n)
   }
   $body=[Text.Encoding]::UTF8.GetString($mem.ToArray()).TrimStart([char]0xFEFF)
  }
  return [pscustomobject]@{StatusCode=$code;Headers=$rh;Content=$body}
 }catch{if($_.Exception.Message -like 'SBOM *'){throw};throw ('SBOM '+$stage+' response processing failed ('+$_.Exception.GetType().Name+')')}
 finally{if($stream){$stream.Dispose()};if($mem){$mem.Dispose()};if($resp){$resp.Dispose()}}
}
function GraphSbom($base,$identity,$ref,$defaultBranch){
 if($ref -cne $defaultBranch){Row 'GitHub dependency graph SBOM' $identity 'Skipped' 'SBOM represents current default branch; selected revision differs.';return}
 try{
  if($script:coreBlocked){throw ('Skipped: '+$script:coreBlocked)}
  $budget=Api 'https://api.github.com/rate_limit';$b=$budget.resources.dependency_sbom
  if($null -ne $b -and $null -ne $b.remaining){Row 'GitHub dependency graph SBOM' $identity 'Information' "SBOM API allowance: $($b.remaining)/$($b.limit) remaining.";if([int]$b.remaining -eq 0){throw 'GitHub API rate limit exceeded (dependency_sbom resource).'}}
  $headers=@{'User-Agent'='ISO-Malicious-Intelligence/1.3.29';Accept='application/vnd.github+json';'X-GitHub-Api-Version'='2026-03-10'}
  foreach($e in (GitHubAuthHeaders ([uri]$base) $script:githubToken).GetEnumerator()){$headers[$e.Key]=$e.Value}
  $prefix="$base/dependency-graph/sbom"
  $watch=[Diagnostics.Stopwatch]::StartNew();$location=$null;$fetch=$null;$polls=0;$lastCode=0
  for($i=0;$watch.Elapsed.TotalSeconds -lt 120;$i++){
   if($script:progressState -and $script:progressState.Cancel){throw 'Skipped: assessment cancelled'}
   if($watch.Elapsed.TotalSeconds -ge 120){break}
   if($script:progressState){$script:progressState.Stage=('Waiting for GitHub SBOM: {0}s / 120s (polls: {1})' -f [int]$watch.Elapsed.TotalSeconds,$polls)}
   $endpoint=if($i -eq 0){"$prefix/generate-report"}else{$fetch}
   $response=$null;$code=0;$rh=$null
   $requestTimeout=[int][math]::Max(1,[math]::Min(10,[math]::Floor(120-$watch.Elapsed.TotalSeconds)));if($i -gt 0){$polls++}
   $stage=if($i -eq 0){'generation'}else{'polling'}
   $response=SbomHttp $endpoint $headers $requestTimeout $stage 65536
   $code=$response.StatusCode;$rh=$response.Headers
   $lastCode=$code
   if($code -in @(403,429)){ $msg=RateMessage $rh $code;if($rh['X-RateLimit-Resource'] -eq 'core' -and $rh['X-RateLimit-Remaining'] -eq '0'){$script:coreBlocked=$msg};throw $msg }
   if($i -eq 0){
    if($code -ne 201 -or !$response){throw "SBOM generation unavailable (HTTP $code)"}
    try{$j=ConvertFrom-Json $response.Content}catch{throw 'SBOM generation returned invalid JSON (HTTP 201)'};$fetch=[string]$j.sbom_url
    if($fetch -notmatch ('^'+[regex]::Escape("$prefix/fetch-report/")+'[0-9a-fA-F-]{36}$')){throw 'Unexpected SBOM report URL'}
   }elseif($code -eq 302){$location=[string]$rh['Location'];if(!$location){throw 'SBOM polling returned HTTP 302 without a download location'};break}elseif($code -notin @(201,202)){throw "SBOM retrieval unavailable (HTTP $code)"}
   if($rh['X-RateLimit-Remaining'] -eq '0'){ $msg=RateMessage $rh 403;if($rh['X-RateLimit-Resource'] -eq 'core'){$script:coreBlocked=$msg};throw $msg }
   $delay=5;$retry=[string]$rh['Retry-After'];$seconds=0;$date=[DateTimeOffset]::MinValue
   if([int]::TryParse($retry,[ref]$seconds)){$delay=[math]::Max(5,$seconds)}elseif([DateTimeOffset]::TryParse($retry,[ref]$date)){$delay=[math]::Max(5,[math]::Ceiling(($date-[DateTimeOffset]::UtcNow).TotalSeconds))}
   if($watch.Elapsed.TotalSeconds+$delay -ge 120){break}
   $wait=[Diagnostics.Stopwatch]::StartNew();while($wait.Elapsed.TotalSeconds -lt $delay -and $watch.Elapsed.TotalSeconds -lt 120){if($script:progressState){if($script:progressState.Cancel){throw 'Skipped: assessment cancelled'};$script:progressState.Stage=('Waiting for GitHub SBOM: {0}s / 120s (polls: {1})' -f [int]$watch.Elapsed.TotalSeconds,$polls)};Start-Sleep -Milliseconds 250}
  }
  if(!$location){throw ("SBOM generation timed out or retry wait exceeds 120-second polling budget; elapsed: $([int]$watch.Elapsed.TotalSeconds)s; retrieval attempts: $polls; last HTTP status: $lastCode. Report availability not established; existing assessment continues.")}
  if($script:progressState -and $script:progressState.Cancel){throw 'Skipped: assessment cancelled'}
  $download=SbomDownloadUri $location
  if($script:progressState){$script:progressState.Stage='Downloading GitHub dependency SBOM'}
  # Never forward credentials or follow another redirect. Read bounded JSON into memory.
  $downloadHeaders=@{'User-Agent'='ISO-Malicious-Intelligence/1.3.29';Accept='application/json'}
  $result=SbomHttp $download $downloadHeaders 30 'download'
  if($result.StatusCode -ne 200){throw "SBOM download unavailable (HTTP $($result.StatusCode)); no credentials forwarded"}
  try{$doc=ConvertFrom-Json $result.Content}catch{throw 'SBOM download returned invalid JSON (HTTP 200)'}
  Row 'GitHub dependency graph SBOM' $identity 'Information' "Report retrieved (HTTP 302 followed by HTTP 200); retrieval attempts: $polls. No credentials forwarded to download endpoint."
  ImportGraphSbom $doc $identity
 }catch{$message=$_.Exception.Message;if($message -notmatch '^(SBOM |GitHub API |Unexpected SBOM |Skipped:)'){$message='SBOM processing failed; technical review required ('+$_.Exception.GetType().Name+')'};Row 'GitHub dependency graph SBOM' $identity 'Unavailable' $message}
}
function CheckOSV($query,$subject){try{$r=Api 'https://api.osv.dev/v1/query' $query;if($null -eq $r){throw 'Empty response'};$found=0;foreach($a in @($r.vulns|Where-Object {$_})){if($a.withdrawn){continue};if(IsMal $a){$found++;Row 'OSV / OpenSSF' $subject 'Reported malicious match' $a.summary $a.id ('https://osv.dev/vulnerability/'+$a.id) @($a.aliases)}elseif(Incident ($a.summary+' '+$a.details)){$found++;Row 'OSV / OpenSSF' $subject 'Potential match' $a.summary $a.id ('https://osv.dev/vulnerability/'+$a.id)}};if(!$found){Row 'OSV / OpenSSF' $subject 'No known match' 'No active malware or incident indicator returned'};if($r.next_page_token){Gap $subject 'OSV results paginated; further results not checked'}}catch{Row 'OSV / OpenSSF' $subject 'Unavailable' $_.Exception.Message}}
function CheckDependencies {
 $items=@($script:deps.Values|Sort-Object Ecosystem,Name,Version)
 # Batch lookup followed by detail retrieval for active malware/incident evidence.
 for($i=0;$i -lt $items.Count;$i+=100){$batch=@($items|Select-Object -Skip $i -First 100);$queries=@($batch|ForEach-Object {@{package=@{ecosystem=$_.Ecosystem;name=$_.Name};version=$_.Version}});try{$r=Api 'https://api.osv.dev/v1/querybatch' @{queries=$queries};if(@($r.results).Count -ne $batch.Count){throw 'Unexpected batch response'};for($j=0;$j -lt $batch.Count;$j++){$d=$batch[$j];$s="$($d.Ecosystem):$($d.Name)@$($d.Version)";if($r.results[$j].vulns -or $r.results[$j].next_page_token){CheckOSV $queries[$j] $s}else{Row 'OSV / OpenSSF' $s 'No known match' $(if($d.Context -eq 'Supplemental' -and ($d.EvidencePaths -match 'managed candidate|property candidate')){'No advisory returned for supplemental version candidate; effective build version not verified'}elseif($d.Context -eq 'Supplemental'){'No advisory returned for supplemental version; effective build version not verified'}else{'No advisory returned for declared version'})}}}catch{foreach($d in $batch){Row 'OSV / OpenSSF' "$($d.Ecosystem):$($d.Name)@$($d.Version)" 'Unavailable' $_.Exception.Message}}}
 foreach($d in $script:ranges.Values){CheckRange $d}
 if(!$script:coreBlocked -and !($script:progressState -and $script:progressState.Cancel)){try{$budgetNow=Api 'https://api.github.com/rate_limit';$need=0;foreach($group in @($items|Group-Object Ecosystem)){$need+=[math]::Ceiling($group.Count/10)};if($budgetNow.resources.core.remaining -lt $need){Row 'GitHub budget' 'Advisory batches' 'Information' "Estimated $need batch requests; remaining $($budgetNow.resources.core.remaining). Use an authorized PAT for broader coverage."}}catch{Row 'GitHub budget' 'Advisory batches' 'Unavailable' $_.Exception.Message}}
 $map=@{PyPI='pip';npm='npm';NuGet='nuget';Maven='maven';RubyGems='rubygems';Go='go';'crates.io'='rust';Packagist='composer'}
 foreach($g in @($items|Group-Object Ecosystem)){for($i=0;$i -lt $g.Count;$i+=10){$b=@($g.Group|Select-Object -Skip $i -First 10);$s=($b|ForEach-Object {"$($_.Name)@$($_.Version)"}) -join ', ';$aff=($b|ForEach-Object {Enc "$($_.Name)@$($_.Version)"}) -join ',';try{$a=@(Api ('https://api.github.com/advisories?type=malware&is_withdrawn=false&per_page=100&ecosystem='+$map[$g.Name]+'&affects='+$aff)|Where-Object {$_});if(!$a.Count){Row 'GitHub malware' $s 'No known match' 'No malware advisory returned for batch'};foreach($h in $a){if($h.withdrawn_at){continue};$matched=$false;foreach($d in $b){$subject="$($d.Ecosystem):$($d.Name)@$($d.Version)";$names=@($h.vulnerabilities|Where-Object {$_.package.ecosystem -eq $map[$g.Name] -and $_.package.name -ieq $d.Name});if(!$names.Count){continue};$exact=@(Api ('https://api.github.com/advisories?type=malware&is_withdrawn=false&per_page=100&ghsa_id='+(Enc $h.ghsa_id)+'&ecosystem='+$map[$g.Name]+'&affects='+(Enc "$($d.Name)@$($d.Version)"))|Where-Object {$_ -and !$_.withdrawn_at -and $_.ghsa_id -eq $h.ghsa_id});if($exact.Count){$matched=$true;Row 'GitHub malware' $subject 'Potential match' $h.summary $h.ghsa_id $h.html_url}};if(!$matched){Gap $h.ghsa_id 'Batch advisory returned but exact affected package/version could not be established'}};if($a.Count -ge 100){Gap $s 'GitHub advisory page limit reached'}}catch{Row 'GitHub malware' $s 'Unavailable' $_.Exception.Message}}}
}
function Assess($url,$ref){
 if($url -notmatch '^https://github\.com/([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9_.-]{1,100})/?$'){throw 'Enter a public https://github.com/owner/repository URL'}
 $owner=$Matches[1];$repo=$Matches[2] -replace '\.git$','';if($repo -in @('.','..','')){throw 'Invalid repository'}
 $identity="$owner/$repo";$base="https://api.github.com/repos/$identity"
 $script:searches=@("(`"$identity`" OR `"$repo`") (malware OR malicious OR backdoor OR trojan OR compromised OR hijacked OR `"supply chain attack`" OR `"credential theft`" OR exfiltration)")
 CheckGitHubBudget
 $meta=Api $base;if($meta.private -or $meta.full_name -ine $identity){throw 'Public repository identity could not be verified'}
 if(!$ref){$ref=$meta.default_branch};$commit=Api "$base/commits/$(Enc $ref)";$sha=[string]$commit.sha;if($sha -notmatch '^[a-f0-9]{40}$'){throw 'Invalid commit response'}
 $script:target=[pscustomobject]@{Repository=$identity;Revision=$ref;Commit=$sha;RepositoryID=$meta.id;UTC=[datetime]::UtcNow.ToString('o')}
 Row 'Identity' $identity 'Information' "Commit $sha; signature verified: $($commit.commit.verification.verified); license: $($meta.license.spdx_id); archived: $($meta.archived)"
 CheckOSV @{commit=$sha} $sha
 try{$tree=Api "$base/git/trees/${sha}?recursive=1";if($tree.truncated){Gap $identity 'GitHub tree truncated'};if(!$tree.tree){Gap $identity 'No tree entries returned'}
 $files=@($tree.tree|Where-Object {$_.type -eq 'blob' -and $_.path -match '(?i)(^|/)(requirements[^/]*\.txt|package\.json|package-lock\.json|npm-shrinkwrap\.json|packages\.lock\.json|composer\.lock|Pipfile\.lock|Cargo\.lock|poetry\.lock|uv\.lock|go\.sum|gradle\.lockfile|Gemfile\.lock|pyproject\.toml|yarn\.lock|pnpm-lock\.yaml|pom\.xml|build\.gradle(?:\.kts)?|go\.mod|Gemfile|Cargo\.toml|composer\.json|.*\.csproj|packages\.config|Directory\.Packages\.props|Dockerfile|.*(?:sbom|cyclonedx|spdx|bom).*\.json)$'});if(!$files.Count){Gap $identity 'No supported dependency files discovered'}
 foreach($f in $files){if($f.mode -eq '120000' -or $f.size -gt 2000000 -or $f.sha -notmatch '^[a-f0-9]{40}$'){Gap $f.path 'Skipped symlink, oversized or invalid blob';continue};try{$blob=Api "$base/git/blobs/$($f.sha)";if($blob.encoding -ne 'base64'){throw 'Unexpected blob encoding'};$content=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($blob.content));ParseManifest $f.path $content}catch{Gap $f.path $_.Exception.Message 'Failed'}}
 foreach($f in @($tree.tree|Where-Object {$_.type -eq 'commit'})){Gap $f.path 'Submodule not inspected'}
 }catch{Gap $identity $_.Exception.Message}
 GraphSbom $base $identity $ref $meta.default_branch
 CheckDependencies
 try{$a=@(Api "$base/security-advisories?per_page=100"|Where-Object {$_});foreach($h in $a){if(Incident ($h.summary+' '+$h.description)){Row 'Repository advisories' $identity 'Potential match' $h.summary $h.ghsa_id $h.html_url}};Row 'Repository advisories' $identity 'Information' "Reviewed $($a.Count) returned advisories";if($a.Count -ge 100){Gap $identity 'Repository advisory page limit reached'}}catch{Row 'Repository advisories' $identity 'Unavailable' $_.Exception.Message}
 $seenResearch=@{}
 foreach($term in @('malware','compromised','"supply chain attack"')){foreach($kind in @('issue','pull-request')){try{$query='repo:'+$identity+' is:'+$kind+' in:title,body '+$term;$q=Enc $query;$r=Api "https://api.github.com/search/issues?per_page=20&q=$q";foreach($h in @($r.items|Where-Object {$_})){if(!$h.html_url -or !$seenResearch.ContainsKey([string]$h.html_url)){Row 'GitHub public research' $identity 'Research lead' $h.title '' $h.html_url;if($h.html_url){$seenResearch[[string]$h.html_url]=$true}}};if(!$r.total_count){Row 'GitHub public research' $identity 'No known match' "No indexed results for $query"};if($r.incomplete_results -or $r.total_count -gt 20){Gap $identity "Search incomplete: $query"}}catch{Row 'GitHub public research' $identity 'Unavailable' ($_.Exception.Message+"; Query: $query")}}}
 try{$s=Api "https://api.scorecard.dev/projects/github.com/$identity";Row 'OpenSSF Scorecard' $identity 'Information' "Score $($s.score); date $($s.date); commit $($s.commit). Posture only, not malware evidence."}catch{if($_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq 404){Row 'OpenSSF Scorecard' $identity 'Unavailable' 'No published result returned (404); not malware evidence'}else{Row 'OpenSSF Scorecard' $identity 'Failed' $_.Exception.Message}}
 Gap $identity 'Repository files and available supplemental SBOM only; complete dependency graph, release binaries and unknown malware not fully assessed.'
 $project=$repo
 $script:searches=@("(`"$identity`" OR `"$project`") (malware OR malicious OR backdoor OR trojan OR compromised OR hijacked OR `"supply chain attack`" OR `"credential theft`" OR exfiltration)")
 foreach($hit in @($script:rows | Where-Object {$_.Status -in @('Reported malicious match','Potential match') -and $_.Source -in @('OSV / OpenSSF','GitHub malware')})){
  if($hit.Advisory -match '^[A-Za-z0-9-]{1,100}$'){$script:searches += ('"'+$hit.Advisory+'" (malware OR malicious OR compromise)')}
 }
 $script:searches += ('"'+$identity+'" ("compromised dependency" OR "malicious package" OR "supply chain attack" OR SBOM)')
 $script:searches=@($script:searches | Select-Object -Unique)

}
function OfficialRegistryUrl($eco){
 switch($eco){'npm'{'https://registry.npmjs.org'};'PyPI'{'https://pypi.org'};'NuGet'{'https://www.nuget.org'};'Maven'{'https://repo.maven.apache.org/maven2'};'Go'{'https://proxy.golang.org'};'RubyGems'{'https://rubygems.org'};'crates.io'{'https://crates.io'};'Packagist'{'https://packagist.org'}}
}
function RegistryHosts($eco){
 switch($eco){'npm'{@('registry.npmjs.org','www.npmjs.com')};'PyPI'{@('pypi.org','files.pythonhosted.org')};'NuGet'{@('api.nuget.org','www.nuget.org','nuget.org')};'Maven'{@('repo.maven.apache.org','repo1.maven.org','central.sonatype.com')};'Go'{@('proxy.golang.org','pkg.go.dev')};'RubyGems'{@('rubygems.org')};'crates.io'{@('crates.io','static.crates.io')};'Packagist'{@('packagist.org','repo.packagist.org')}}
}
function ValidSourceUrl($value){
 $u=$null
 if(![uri]::TryCreate($value,[UriKind]::Absolute,[ref]$u)){return $false}
 return ($u.Scheme -eq 'https' -and $u.Port -eq 443 -and !$u.UserInfo -and !$u.Query -and !$u.Fragment -and $u.HostNameType -eq [UriHostNameType]::Dns)
}
function CheckPackageSource($eco,$name,$version,$kind,$sourceUrl){
 $subject="$eco`:$name@$version"; $src='Package source verification'
 if([string]::IsNullOrWhiteSpace($kind)){$kind='Not provided'}
 $displayUrl=$sourceUrl;if([string]::IsNullOrWhiteSpace($sourceUrl)){$displayUrl='Not provided'}
 Row $src $subject 'Information' ("Declared acquisition source: $kind; URL: $displayUrl")
 if($kind -in @('Not provided','Unknown','Unknown / Not Provided') -or [string]::IsNullOrWhiteSpace($sourceUrl)){Row $src $subject 'Partial' 'Package acquisition source or URL not provided or unknown. Source verification incomplete; no connection to a supplied URL was made. Malware intelligence checks continue.';return}
 if($kind -ne 'Official public registry'){Row $src $subject 'Partial' 'Source requires assessor verification of approval, ownership and provenance. Only official registry metadata is queried; the declared acquisition source is not independently verified.';return}
 if(!(ValidSourceUrl $sourceUrl) -or ([uri]$sourceUrl).Host -notin @(RegistryHosts $eco)){Row $src $subject 'Partial' 'Declared official registry does not match the recognized HTTPS registry hosts. Verify source manually.';return}
 Row $src $subject 'Information' 'Recognized registry hostname; supplied URL path and actual artifact are not verified.'
 $n=Enc $name;$v=Enc $version;$endpoint='';$publisher='';$checksum='Not established'
 switch($eco){
 'npm'{$endpoint="https://registry.npmjs.org/$n/$v"}
 'PyPI'{$endpoint="https://pypi.org/pypi/$n/$v/json"}
 'NuGet'{$n=Enc ($name.ToLowerInvariant());$endpoint="https://api.nuget.org/v3-flatcontainer/$n/index.json"}
 'RubyGems'{$endpoint="https://rubygems.org/api/v2/rubygems/$n/versions/$v.json"}
 'crates.io'{$endpoint="https://crates.io/api/v1/crates/$n/$v"}
 }
 if(!$endpoint){Row $src $subject 'Partial' 'Automated version metadata lookup is not implemented for this ecosystem. Verify version and publisher manually.';return}
 try{
  $r=Api $endpoint;$match=$false
  switch($eco){
   'npm'{$match=($r.name -ceq $name -and $r.version -ceq $version);$publisher=[string]$r._npmUser.name;if($r.dist.integrity -or $r.dist.shasum){$checksum='Published integrity metadata present'}}
   'PyPI'{$match=(($r.info.name.ToLowerInvariant() -replace '[-_.]+','-') -eq ($name.ToLowerInvariant() -replace '[-_.]+','-') -and $r.info.version -ceq $version);$publisher=[string]$r.info.author;if(@($r.urls|Where-Object {$_.digests.sha256}).Count){$checksum='Published SHA-256 metadata present'}}
   'NuGet'{$match=($version -in @($r.versions))}
   'RubyGems'{$match=($r.name -ceq $name -and $r.version -ceq $version);$publisher=[string]$r.authors;if($r.sha){$checksum='Published checksum present'}}
   'crates.io'{$match=($r.version.crate -ceq $name -and $r.version.num -ceq $version);$publisher=[string]$r.version.published_by.login;if($r.version.checksum){$checksum='Published checksum present'}}
  }
  if($match){Row $src $subject 'Registry version found' ("Exact version returned by registry metadata. Publisher/author (self-reported where applicable): $publisher; checksum: $checksum. Actual artifact integrity not verified.") '' $endpoint}else{Row $src $subject 'Partial' 'Exact identity/version not confirmed by registry response.' '' $endpoint}
 }catch{Row $src $subject 'Unavailable' 'Registry metadata lookup failed or version unavailable. Verify manually; no malware inference.' '' $endpoint}
}

# Registry metadata only. No artifact downloads or arbitrary mirror requests.
function NormalizeArtifactHash($value,$algorithm){
 $length=if($algorithm -eq 'SHA-256'){32}elseif($algorithm -eq 'SHA-512'){64}else{return ''}
 $value=([string]$value).Trim();$prefix=$algorithm.ToLowerInvariant().Replace('-','')+'-'
 if($value.StartsWith($prefix,[StringComparison]::Ordinal)){$value=$value.Substring($prefix.Length)}
 if($value -match ('^[0-9a-fA-F]{'+($length*2)+'}$')){return $value.ToLowerInvariant()}
 try{$bytes=[Convert]::FromBase64String($value);if($bytes.Length -eq $length){return ([BitConverter]::ToString($bytes)).Replace('-','').ToLowerInvariant()}}catch{}
 return ''
}
function NuGetCatalogUri($value){
 $u=$null
 if(![uri]::TryCreate([string]$value,[UriKind]::Absolute,[ref]$u) -or $u.Scheme -ne 'https' -or $u.Host -ne 'api.nuget.org' -or $u.Port -ne 443 -or $u.UserInfo -or $u.Query -or $u.Fragment -or $u.AbsolutePath -notmatch '^/v3/catalog0/data/[^/]+/[^/]+\.json$'){throw 'Invalid or unapproved NuGet catalog endpoint'}
 return $u.AbsoluteUri
}
function NuGetCatalogHash($r,$name,$version,$endpoint){
 if($r.id -ine $name -or $r.version -ine $version){throw 'NuGet catalog identity mismatch'}
 $alg=switch(([string]$r.packageHashAlgorithm).ToUpperInvariant().Replace('-','')){'SHA512'{'SHA-512'};'SHA256'{'SHA-256'};default{throw 'Unsupported NuGet catalog hash algorithm'}}
 $h=NormalizeArtifactHash $r.packageHash $alg
 if(!$h){throw 'Invalid or missing NuGet catalog hash'}
 [pscustomobject]@{File=($name.ToLowerInvariant()+'.'+$version.ToLowerInvariant()+'.nupkg');Algorithm=$alg;Hash=$h;Endpoint=$endpoint}
}
function HashLookupError($record){
 $code='unavailable';if($record.Exception.Response){try{$code=[int]$record.Exception.Response.StatusCode}catch{}}
 $message=([string]$record.Exception.Message) -replace '[\r\n]',' '
 if($script:githubToken){$message=$message.Replace($script:githubToken,'[redacted]')}
 $message=$message -replace '(?i)(github_pat_|gh[pousr]_)[A-Za-z0-9_]+','[redacted]'
 if($message.Length -gt 500){$message=$message.Substring(0,500)}
 return "HTTP status: $code; error: $message"
}
function ReputationHash($value,$algorithm){
 $length=switch($algorithm){'SHA-1'{40};'SHA-256'{64};default{0}}
 if($length -and ([string]$value -cmatch ('^[0-9a-fA-F]{'+$length+'}$'))){return ([string]$value).ToLowerInvariant()}
 return ''
}
function AddReputationCandidate($file,$algorithm,$value,$endpoint){
 $h=ReputationHash $value $algorithm
 if($file -and $h){Row 'VirusTotal research candidate' $file 'Not reviewed' "$algorithm $h" '' $endpoint}
}
function MetadataHashes($eco,$name,$version,$base){
 $n=Enc $name;$v=Enc $version
 $script:hashEndpoint=$base
 switch($eco){
 'npm'{
 $endpoint="$base/$n/$v";$script:hashEndpoint=$endpoint;$r=Api $endpoint
 if($r.name -cne $name -or $r.version -cne $version){throw 'Registry identity mismatch'}
 $file=[IO.Path]::GetFileName(([uri]$r.dist.tarball).AbsolutePath)
 AddReputationCandidate $file 'SHA-1' $r.dist.shasum $endpoint
 foreach($alg in @('SHA-512','SHA-256')){
 $prefix=$alg.ToLowerInvariant().Replace('-','')+'-'
 $values=@(([string]$r.dist.integrity -split '\s+')|Where-Object {$_.StartsWith($prefix,[StringComparison]::Ordinal)}|ForEach-Object {NormalizeArtifactHash $_ $alg}|Where-Object {$_}|Select-Object -Unique)
 if($file -and $values.Count -eq 1){if($alg -eq 'SHA-256'){AddReputationCandidate $file $alg $values[0] $endpoint};[pscustomobject]@{File=$file;Algorithm=$alg;Hash=$values[0];Endpoint=$endpoint}}
 }
 }
 'PyPI'{
 $endpoint="$base/pypi/$n/$v/json";$script:hashEndpoint=$endpoint;$r=Api $endpoint
 if(($r.info.name.ToLowerInvariant() -replace '[-_.]+','-') -ne ($name.ToLowerInvariant() -replace '[-_.]+','-') -or $r.info.version -cne $version){throw 'Registry identity mismatch'}
 foreach($f in @($r.urls)){foreach($alg in @('SHA-512','SHA-256')){$key=$alg.ToLowerInvariant().Replace('-','');$h=NormalizeArtifactHash $f.digests.$key $alg;if($f.filename -and $h){if($alg -eq 'SHA-256'){AddReputationCandidate $f.filename $alg $h $endpoint};[pscustomobject]@{File=$f.filename;Algorithm=$alg;Hash=$h;Endpoint=$endpoint}}}}
 }
 'RubyGems'{
 if($base -cne 'https://rubygems.org'){throw 'Unapproved registry'}
 $endpoint="$base/api/v2/rubygems/$n/versions/$v.json";$script:hashEndpoint=$endpoint;$r=Api $endpoint
 if($r.name -cne $name -or $r.version -cne $version){throw 'Registry identity mismatch'}
 $file="$name-$version.gem";if($r.platform -and $r.platform -ne 'ruby'){$file="$name-$version-$($r.platform).gem"}
 if([string]$r.sha -match '^[a-fA-F0-9]{64}$'){$h=([string]$r.sha).ToLowerInvariant();AddReputationCandidate $file 'SHA-256' $h $endpoint;[pscustomobject]@{File=$file;Algorithm='SHA-256';Hash=$h;Endpoint=$endpoint}}
 }
 'crates.io'{
 if($base -cne 'https://crates.io'){throw 'Unapproved registry'}
 $endpoint="$base/api/v1/crates/$n/$v";$script:hashEndpoint=$endpoint;$r=Api $endpoint
 if($r.version.crate -cne $name -or $r.version.num -cne $version){throw 'Registry identity mismatch'}
 $file="$name-$version.crate"
 if([string]$r.version.checksum -match '^[a-fA-F0-9]{64}$'){$h=([string]$r.version.checksum).ToLowerInvariant();AddReputationCandidate $file 'SHA-256' $h $endpoint;[pscustomobject]@{File=$file;Algorithm='SHA-256';Hash=$h;Endpoint=$endpoint}}
 }
 'NuGet'{
 if($name -notmatch '^[A-Za-z0-9_.-]+$' -or $version -notmatch '^[A-Za-z0-9.+-]+$'){throw 'Invalid NuGet identity'}
 $n=Enc $name.ToLowerInvariant();$v=Enc $version.ToLowerInvariant();$file="$n.$v.nupkg"
 if($base -ceq 'https://api.nuget.org/v3-flatcontainer'){
 $endpoint="https://api.nuget.org/v3/registration5-gz-semver2/$n/$v.json";$script:hashEndpoint=$endpoint
 $registration=Api $endpoint
 $endpoint=NuGetCatalogUri $registration.catalogEntry;$script:hashEndpoint=$endpoint
 $catalog=Api $endpoint
 $entry=NuGetCatalogHash $catalog $name $version $endpoint
 if($entry.Algorithm -eq 'SHA-256'){AddReputationCandidate $entry.File $entry.Algorithm $entry.Hash $endpoint};$entry
 }else{throw 'Unapproved registry'}
 }
 }
}
function CheckPublishedHashes($eco,$name,$version){
 $src='Published package hashes';$subject="$eco`:$name@$version"
 $base=switch($eco){'npm'{'https://registry.npmjs.org'};'PyPI'{'https://pypi.org'};'NuGet'{'https://api.nuget.org/v3-flatcontainer'};'RubyGems'{'https://rubygems.org'};'crates.io'{'https://crates.io'}}
 if(!$base){Row $src $subject 'Partial' 'Official hash lookup not implemented for this ecosystem.';return}
 try{$official=@(MetadataHashes $eco $name $version $base)}catch{Row $src $subject 'Unavailable' ('Official hash lookup failed; integrity not verified. '+(HashLookupError $_)) '' $script:hashEndpoint;return}
 if(!$official.Count -and !@($script:rows|Where-Object Source -eq 'VirusTotal research candidate').Count){Row $src $subject 'Partial' 'Official published hash unavailable.';return}
 foreach($h in $official){Row $src $subject 'Information' "Official published hash: $($h.Algorithm) $($h.Hash); artifact: $($h.File)" '' $h.Endpoint}
 $files=@($official|ForEach-Object {$_.File}|Select-Object -Unique)
 if($files.Count -gt 1){Row $src $subject 'Information' ('Multiple downloadable files exist. Confirm the intended file with the requester or a technical resource. Available: '+($files -join '; '))}
 Row $src $subject 'Information' 'Published hashes are for reputation research only. Actual artifact integrity has not been independently verified.'
}
# Metadata screening only: never follow publisher-supplied URLs or execute scripts.
function MetadataAge($subject,$label,$value,$endpoint){
 $date=[datetimeoffset]::MinValue
 if(!$value -or ![datetimeoffset]::TryParse([string]$value,[ref]$date) -or $date -gt [datetimeoffset]::UtcNow){Row 'Package metadata intelligence' $subject 'Partial' "$label date unavailable or invalid." '' $endpoint;return}
 $days=[math]::Floor(([datetimeoffset]::UtcNow-$date).TotalDays)
 $age=if($days -ge 365){'{0} years, {1} months (approx.)' -f [math]::Floor($days/365),[math]::Floor(($days%365)/30)}elseif($days -ge 30){'{0} months, {1} days (approx.)' -f [math]::Floor($days/30),($days%30)}else{"$days days"}
 $guidance=if($days -le 30){'Recently published: confirm the release is expected. This is not proof of malware.'}else{'Publication date is informational, not a safety guarantee.'}
 $status=if($days -le 30){'Risk indicator'}else{'Information'}
 Row 'Package metadata intelligence' $subject $status "$label age: $age ($days days); published $($date.UtcDateTime.ToString('yyyy-MM-dd')) UTC. $guidance" '' $endpoint
}
function CheckMetadataRisk($eco,$name,$version){
 $subject="$eco`:$name@$version";$src='Package metadata intelligence';$n=Enc $name;$v=Enc $version
 $endpoint=switch($eco){'npm'{"https://registry.npmjs.org/$n"};'PyPI'{"https://pypi.org/pypi/$n/$v/json"};'RubyGems'{"https://rubygems.org/api/v2/rubygems/$n/versions/$v.json"};'crates.io'{"https://crates.io/api/v1/crates/$n/$v"};'NuGet'{"https://api.nuget.org/v3/registration5-gz-semver2/$($n.ToLowerInvariant())/$($v.ToLowerInvariant()).json"}}
 if(!$endpoint){Row $src $subject 'Not supported' 'Enhanced metadata screening is not yet supported for this ecosystem. Existing malware checks still apply.';return}
 try{
 $r=Api $endpoint;$repo='';$publisher='';$date=$null;$withdrawn=$null
 switch($eco){
 'npm'{
 $prop=$r.versions.PSObject.Properties[$version];if(!$prop){throw 'Exact version not returned'};$m=$prop.Value
 if($m.name -cne $name -or $m.version -cne $version){throw 'Registry identity mismatch'}
 MetadataAge $subject 'Package' $r.time.created $endpoint
 $date=$r.time.PSObject.Properties[$version].Value;$publisher=[string]$m._npmUser.name;$repo=if($m.repository -is [string]){$m.repository}else{$m.repository.url}
 if($null -ne $r.maintainers){Row $src $subject 'Information' "Current registry maintainer count: $(@($r.maintainers | Where-Object {$_}).Count). Count alone is not evidence of compromise." '' $endpoint}else{Row $src $subject 'Partial' 'Maintainer count unavailable.' '' $endpoint}
 $withdrawn=[bool]$m.deprecated
 $hooks=@('preinstall','install','postinstall','prepare' | Where-Object {$m.scripts -and $m.scripts.PSObject.Properties[$_] -and $m.scripts.PSObject.Properties[$_].Value})
 if($hooks.Count){Row $src $subject 'Risk indicator' ('Automatic installation script detected: '+($hooks -join ', ')+'. Confirm with the requester why automatic commands are needed during installation. If unknown, coordinate with a technical resource to review the commands and their behavior before approval. Scripts were not executed or inspected beyond metadata.') '' $endpoint}else{Row $src $subject 'Information' 'No automatic installation scripts identified in the package metadata screened. This does not guarantee that the software or its dependencies will not execute commands during installation.' '' $endpoint}
 }
 'PyPI'{if(($r.info.name.ToLowerInvariant() -replace '[-_.]+','-') -ne ($name.ToLowerInvariant() -replace '[-_.]+','-') -or $r.info.version -cne $version){throw 'Registry identity mismatch'};$publisher=[string]$r.info.author;$repo=[string]$r.info.project_urls.Source;$date=@($r.urls|ForEach-Object {$_.upload_time_iso_8601}|Where-Object {$_}|Sort-Object)[0];$withdrawn=@($r.urls|Where-Object {$_.yanked}).Count -gt 0}
 'RubyGems'{if($r.name -cne $name -or $r.version -cne $version){throw 'Registry identity mismatch'};$publisher=[string]$r.authors;$repo=$r.source_code_uri;$date=$r.version_created_at}
 'crates.io'{if($r.version.crate -cne $name -or $r.version.num -cne $version){throw 'Registry identity mismatch'};$publisher=$r.version.published_by.login;$date=$r.version.created_at;$withdrawn=$r.version.yanked}
 'NuGet'{$endpoint=NuGetCatalogUri $r.catalogEntry;$r=Api $endpoint;if($r.id -ne $name -or $r.version -ne $version){throw 'Registry identity mismatch'};$publisher=($r.authors -join ', ');$date=$r.published;$repo=$r.repository.url;if($r.listed -is [bool]){$withdrawn=!$r.listed}}
 }
 MetadataAge $subject 'Version' $date $endpoint
 if($publisher){Row $src $subject 'Information' "Reported publisher or author: $publisher. Identity and ownership history not independently verified." '' $endpoint}else{Row $src $subject 'Partial' 'Publisher or author information unavailable.' '' $endpoint}
 if($repo){Row $src $subject 'Information' "Reported source code repository: $repo. Source link was not opened; build origin not independently verified." '' $endpoint}else{Row $src $subject 'Partial' 'Source repository not established from returned metadata.' '' $endpoint}
 if($withdrawn -eq $true){Row $src $subject 'Risk indicator' 'Registry indicates deprecation, withdrawal or unlisting. Verify the reason before approval; this is not proof of malware.' '' $endpoint}elseif($withdrawn -eq $false){Row $src $subject 'Information' 'No deprecation, withdrawal or unlisting flag reported by the returned metadata.' '' $endpoint}else{Row $src $subject 'Partial' 'Withdrawal or deprecation status not established from registry metadata.' '' $endpoint}
 if($eco -ne 'npm'){Row $src $subject 'Partial' 'Package age, maintainer count and installation script screening not implemented for this ecosystem.' '' $endpoint}
 }catch{Row $src $subject 'Unavailable' ('Package information could not be fully retrieved: '+$_.Exception.Message+'. Malware advisory checks run independently.') '' $endpoint}
}

function AssessPackage($eco,$name,$version,$kind,$sourceUrl){
 if($eco -notin @('npm','PyPI','NuGet','Maven','Go','RubyGems','crates.io','Packagist')){throw 'Select an ecosystem'}
 Candidate $eco $name $version 'Manual package input'
 if($script:deps.Count -ne 1){throw 'Enter a supported exact package version and name'}
 $script:target=[pscustomobject]@{Mode='Manual package';Ecosystem=$eco;Name=$name;Version=$version;AcquisitionSource=$kind;SourceURL=$sourceUrl;UTC=[datetime]::UtcNow.ToString('o')}
 CheckPackageSource $eco $name $version $kind $sourceUrl
 CheckPublishedHashes $eco $name $version
 CheckDependencies
 CheckMetadataRisk $eco $name $version
 $script:searches=@('"'+$name+'" "'+$version+'" (malware OR malicious OR compromised OR backdoor)')
 foreach($hit in $script:rows){if($hit.Status -in @('Reported malicious match','Potential match') -and $hit.Advisory -match '^[A-Za-z0-9-]{1,100}$'){$script:searches+=('"'+$hit.Advisory+'" (malware OR malicious OR compromise)')}}
}
function MergeAdvisoryResults {
 $remove=New-Object 'System.Collections.Generic.List[object]'
 foreach($r in @($script:rows|Where-Object {$_.Source -eq 'GitHub malware' -and $_.Status -eq 'Potential match'})){
  $match=@($script:rows|Where-Object {$_.Source -eq 'OSV / OpenSSF' -and $_.Status -eq 'Reported malicious match' -and $_.Subject -ceq $r.Subject -and ($_.Advisory -eq $r.Advisory -or $r.Advisory -in @($_.Aliases))})
  if($match.Count -eq 1){$m=$match[0];$m.Source='OSV / OpenSSF + GitHub malware';$m.Detail += (' | GitHub corroboration: '+$r.Advisory+' '+$r.Reference);$m.DetectionReason += '; exact GitHub package/version query corroborated';$remove.Add($r)}
 }
 foreach($r in $remove){[void]$script:rows.Remove($r)}
}
function AnnotateResults {
 $index=@{};$batchIndex=@{}
 foreach($d in $script:deps.Values){$index["$($d.Ecosystem):$($d.Name)@$($d.Version)"]=@($d);$key="$($d.Name)@$($d.Version)";$batchIndex[$key]=@($batchIndex[$key])+@($d)}
 foreach($d in $script:ranges.Values){$index["$($d.Ecosystem):$($d.Name) $($d.Range)"]=@($d)}
 foreach($r in $script:rows){
  $ctx='Repository / source';$evidence='';$ds=@()
  if($r.Source -in @('Assessment Limitation','Scope','Container reference')){$ctx=Context $r.Subject;$evidence=$r.Subject}
  elseif($r.Source -in @('OSV / OpenSSF','GitHub malware')){
   if($index.ContainsKey($r.Subject)){$ds=@($index[$r.Subject])}elseif($r.Source -eq 'GitHub malware'){foreach($key in ($r.Subject -split ', ')){if($batchIndex.ContainsKey($key)){$ds+=@($batchIndex[$key]|Where-Object {$_})}}}elseif($index.ContainsKey($r.Subject)){$ds=@($index[$r.Subject])}
   if($ds.Count){$ctx=if(@($ds|Where-Object Context -ne 'Supplemental').Count){'Project/development or mixed'}else{'Supplemental'};$evidence=(@($ds|ForEach-Object {$_.EvidencePaths}|Select-Object -Unique) -join '; ')}
  }
  $r|Add-Member NoteProperty Context $ctx -Force;$r|Add-Member NoteProperty Evidence $evidence -Force
 }
}
function AdvisoryUrl($id){
 if($id -cmatch '^MAL-[0-9]{4}-[0-9]+$'){return 'https://osv.dev/vulnerability/'+$id}
 if($id -match '^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$'){return 'https://github.com/advisories/'+$id}
 if($id -cmatch '^CVE-[0-9]{4}-[0-9]{4,}$'){return 'https://nvd.nist.gov/vuln/detail/'+$id}
}
function ContainerReputationCandidates($rows){
 $seen=@{}
 foreach($r in @($rows | Where-Object Source -eq 'Container reference')){
  if($r.Detail -match '^(?:--platform=\S+\s+)?([^\s@]+)@sha256:([a-fA-F0-9]{64})(?=\s|$)'){
   $image=$Matches[1];$hash=ReputationHash $Matches[2] 'SHA-256';$key=$image+'@'+$hash
   if($hash -and !$seen.ContainsKey($key)){$seen[$key]=$true;[pscustomobject]@{Candidate=[pscustomobject]@{Subject=$image;Source='Container reference'};Hash=$hash;Algorithm='SHA-256'}}
  }
 }
}
function ResetData {$script:rows=New-Object 'System.Collections.Generic.List[object]';$script:deps=@{};$script:ranges=@{};$script:target=$null;$script:searches=@();$script:budget='';$script:coreBlocked='';$script:blobCache=@{};$script:graphStats=$null;$script:pomCache=@{}}
function FormatAdvisoryAliases($aliases){
 return ((@($aliases | Where-Object {$_ -is [string] -and $_.Trim()} | Sort-Object -Unique)) -join '; ')
}
function GetAssessmentSummary {
 $candidateNames=@{};foreach($d in $script:deps.Values){if($d.EvidencePaths -match 'managed candidate|property candidate'){$candidateNames["$($d.Ecosystem)|$($d.Name)"]=$true}};$withCandidate=@($script:ranges.Values|Where-Object {$candidateNames.ContainsKey("$($_.Ecosystem)|$($_.Name)")}).Count
 $rows=@($script:rows.ToArray());$limits=@($rows|Where-Object {$_.Status -in @('Partial','Unavailable','Failed','Not supported','Rate limit exceeded','Skipped')})
 $fail=@($limits|Where-Object {$_.Status -in @('Failed','Rate limit exceeded') -or ($_.Status -eq 'Unavailable' -and $_.Detail -notmatch 'No published result returned')})
 $expected=@($limits|Where-Object {$_.Status -ne 'Skipped' -and $_.Status -notin @('Failed','Rate limit exceeded') -and !($_.Status -eq 'Unavailable' -and $_.Detail -notmatch 'No published result returned')})
 $project=@($expected|Where-Object Context -ne 'Supplemental').Count;$supp=@($expected|Where-Object Context -eq 'Supplemental').Count
 "Reported matches: $(@($rows|Where-Object Status -eq 'Reported malicious match').Count) | Potential: $(@($rows|Where-Object Status -eq 'Potential match').Count) | Review indicators: $(@($rows|Where-Object Status -eq 'Risk indicator').Count)`r`n$(if($script:target.Mode -eq 'Manual package'){'Exact package versions assessed'}else{'Exact project/development versions'}): $(@($script:deps.Values|Where-Object Context -ne 'Supplemental').Count) | Supplemental-only: $(@($script:deps.Values|Where-Object Context -eq 'Supplemental').Count) | Unresolved manifest declarations: $($script:ranges.Count)$(if($script:target.Repository){" (with static candidates: $withCandidate; without: $($script:ranges.Count-$withCandidate))"})`r`nAssessment coverage summary (entries): project/repository $project | supplemental $supp | failed checks $($fail.Count) | skipped checks $(@($rows|Where-Object Status -eq 'Skipped').Count)$(if($script:target.Repository){"`r`nAssessment limitation occurrences: $($expected.Count) | Unsupported coverage entries: $(@($rows|Where-Object Status -eq 'Not supported').Count)";$graph=@($rows|Where-Object {$_.Source -eq 'GitHub dependency graph SBOM' -and $_.Detail -match 'SBOM package entries reviewed:'});if($graph.Count){"`r`nGitHub SBOM: $($graph[0].Detail)"};$mc=@($rows|Where-Object {$_.Source -eq 'Maven metadata' -and $_.Detail -like 'Static managed version candidate:*'});if($mc.Count){"`r`nMaven managed candidate declarations: $($mc.Count) (effective versions unverified)"}})"
}

if($SelfTest){
 $fixtureRows=@([pscustomobject]@{Source='Container reference';Detail=('node:22@sha256:'+('a'*64)+' AS frontend')},[pscustomobject]@{Source='Container reference';Detail=('python:3.11@sha256:'+('b'*64)+' AS runtime')},[pscustomobject]@{Source='Container reference';Detail='node:22'},[pscustomobject]@{Source='Container reference';Detail=('node:22@sha256:'+('a'*64)+' AS frontend')})
 $vtTest=@(ContainerReputationCandidates $fixtureRows);if($vtTest.Count -ne 2 -or $vtTest[0].Hash -ne ('a'*64) -or $vtTest[1].Candidate.Subject -ne 'python:3.11'){throw 'Container digest research self-test failed'}
 Write-Output 'Container digest research self-test passed'
}

ResetData
if($SelfTest){$fixture=@'
/* implementation "org.demo:ignored:1.0.0" */
implementation "org.demo:actual:2.0.0"
'@
ParseGradle 'build.gradle' $fixture;if(!$script:deps.ContainsKey('Maven|org.demo:actual|2.0.0') -or $script:deps.Count -ne 1){throw 'Gradle comment regression test failed'};ResetData}
if($SelfTest){ParseGradle 'build.gradle' ('ext.demoVersion = "2.3.4"'+"`n"+'implementation "org.demo:child:$demoVersion"');if(!$script:deps.ContainsKey('Maven|org.demo:child|2.3.4') -or $script:deps['Maven|org.demo:child|2.3.4'].Context -ne 'Supplemental' -or $script:ranges.Count -ne 1){throw 'Gradle property candidate self-test failed'};ResetData;Write-Output 'Gradle property candidate self-test passed'}
if($SelfTest){ParseManifest 'pom.xml' '<project><properties><demo.version>1.2.3</demo.version></properties><dependencies><dependency><groupId>org.demo</groupId><artifactId>demo</artifactId><version>${demo.version}</version></dependency></dependencies></project>';ParseManifest 'build.gradle' 'implementation "org.demo:other:2.0.0"';if(!$script:deps.ContainsKey('Maven|org.demo:demo|1.2.3') -or !$script:deps.ContainsKey('Maven|org.demo:other|2.0.0')){throw 'Java parser self-test failed'};ResetData;Write-Output 'Java parser self-test passed'}
if($SelfTest){ResetData;$script:pomCache['org.demo:parent:1.0.0']=ReadPomXml '<project><groupId>org.demo</groupId><artifactId>parent</artifactId><version>1.0.0</version><dependencyManagement><dependencies><dependency><groupId>org.demo</groupId><artifactId>child</artifactId><version>2.0.0</version></dependency></dependencies></dependencyManagement><profiles><profile><id>demo</id></profile></profiles></project>';ParsePom 'pom.xml' '<project><parent><groupId>org.demo</groupId><artifactId>parent</artifactId><version>1.0.0</version></parent><artifactId>app</artifactId><dependencies><dependency><groupId>org.demo</groupId><artifactId>child</artifactId></dependency></dependencies></project>';if(!$script:deps.ContainsKey('Maven|org.demo:child|2.0.0') -or $script:ranges.Count -ne 1){throw 'Maven managed candidate self-test failed'};ResetData;Write-Output 'Maven managed candidate self-test passed'}
if($SelfTest){ResetData;Candidate 'npm' 'existing' '1.0.0' 'package-lock.json';ImportGraphSbom (ConvertFrom-Json '{"spdxVersion":"SPDX-2.3","packages":[{"SPDXID":"SPDXRef-Repository"},{"externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:npm/existing@1.0.0"}]},{"externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:npm/extra@2.0.0"}]}]}') 'test/repo';if($script:deps.Count -ne 2 -or $script:deps['npm|extra|2.0.0'].Context -ne 'Supplemental' -or $script:deps['npm|existing|1.0.0'].Context -eq 'Supplemental'){throw 'Graph SBOM self-test failed'};ResetData;Write-Output 'Graph SBOM self-test passed';}
if($SelfTest){if((FormatAdvisoryAliases @('GHSA-test','GHSA-test','MAL-test')) -ne 'GHSA-test; MAL-test' -or (FormatAdvisoryAliases @()) -ne ''){throw 'Alias display self-test failed'};Write-Output 'Alias display self-test passed'}
if($SelfTest){ResetData;ParseManifest 'package-lock.json' '{"lockfileVersion":1,"dependencies":{"demo":{"version":"1.2.3","dependencies":{"nested":{"version":"2.0.0"},"demo":{"version":"1.2.3"}}},"external":{"version":"1.0.0","resolved":"https://example.org/external.tgz"},"range":{"version":"^1.0.0"}}}';if($script:deps.Count -ne 2 -or !$script:deps.ContainsKey('npm|demo|1.2.3') -or !$script:deps.ContainsKey('npm|nested|2.0.0') -or @($script:rows|Where-Object Status -eq 'Partial').Count -ne 2){throw 'npm v1 parser self-test failed'};Write-Output 'npm v1 parser self-test passed'}
if($SelfTest){if((ReputationHash ('A'*40) 'SHA-1') -cne ('a'*40) -or (ReputationHash ('b'*64) 'SHA-256') -cne ('b'*64) -or (ReputationHash ('c'*128) 'SHA-512') -or (ReputationHash 'invalid' 'SHA-1')){throw 'VirusTotal hash validation self-test failed'};ResetData;AddReputationCandidate 'test.tgz' 'SHA-1' ('a'*40) 'https://registry.npmjs.org/test/1.0.0';if($script:rows.Count -ne 1 -or $script:rows[0].Status -ne 'Not reviewed'){throw 'VirusTotal candidate self-test failed'};Write-Output 'VirusTotal manual research self-tests passed';ResetData;foreach($term in @('malware','compromised','supply chain attack')){foreach($kind in @('issue','pull-request')){Row 'GitHub public research' 'example/test' 'Unavailable' ("Skipped: assessment cancelled or time limit reached; Query: $kind $term")}};Row 'GitHub public research' 'example/test' 'Unavailable' 'GitHub API connection failed; Query: issue malware';Row 'GitHub public research' 'example/test' 'Unavailable' 'GitHub API temporarily rate limited (HTTP 429); Query: issue malware';Row 'GitHub malware' 'example/test' 'Unavailable' 'Skipped: GitHub API rate limit exceeded';AnnotateResults;$testSummary=GetAssessmentSummary;if(@($script:rows|Where-Object Status -eq 'Skipped').Count -ne 7 -or @($script:rows|Where-Object Status -eq 'Unavailable').Count -ne 1 -or @($script:rows|Where-Object Status -eq 'Rate limit exceeded').Count -ne 1 -or $testSummary -notmatch 'failed checks 2 \| skipped checks 7'){throw 'Cancellation classification self-test failed'};Write-Output 'Cancellation classification and counter self-tests passed';ResetData;if((AdvisoryUrl 'MAL-2025-6023') -ne 'https://osv.dev/vulnerability/MAL-2025-6023' -or (AdvisoryUrl 'GHSA-9x64-5r7x-2q53') -ne 'https://github.com/advisories/GHSA-9x64-5r7x-2q53' -or (AdvisoryUrl 'https://example.com')){throw 'Advisory URL self-test failed'};Write-Output 'Advisory URL self-tests passed';if((OfficialRegistryUrl 'npm') -cne 'https://registry.npmjs.org' -or (OfficialRegistryUrl 'PyPI') -cne 'https://pypi.org' -or (OfficialRegistryUrl 'NuGet') -cne 'https://www.nuget.org'){throw 'Registry URL mapping test failed'};Write-Host 'Registry URL self-tests passed';$testUri='https://api.nuget.org/v3/catalog0/data/2023.03.08.00.00.00/newtonsoft.json.13.0.3.json';$testCatalog=@{id='Newtonsoft.Json';version='13.0.3';packageHashAlgorithm='SHA512';packageHash=[Convert]::ToBase64String((New-Object byte[] 64))};$testHash=NuGetCatalogHash $testCatalog 'Newtonsoft.Json' '13.0.3' (NuGetCatalogUri $testUri);if($testHash.Hash -ne ('0'*128) -or $testHash.Algorithm -ne 'SHA-512' -or $testHash.File -ne 'newtonsoft.json.13.0.3.nupkg'){throw 'NuGet catalog self-test failed'};$rejected=$false;try{NuGetCatalogUri 'https://api.nuget.org.example.com/v3/catalog0/data/a/b.json'|Out-Null}catch{$rejected=$true};if(!$rejected){throw 'NuGet catalog endpoint self-test failed'};Write-Output 'NuGet catalog self-tests passed';if((NormalizeArtifactHash ('sha512-'+[Convert]::ToBase64String((New-Object byte[] 64))) 'SHA-512') -ne ('0'*128)){throw 'Automatic hash normalization self-test failed'};ParseManifest 'requirements.txt' "Example_Pkg==1.2.6`nother>=2";if(!$script:deps.ContainsKey('PyPI|example-pkg|1.2.6') -or $script:rows.Count -ne 1){throw 'Self-test failed'};ParseManifest 'package-lock.json' '{"lockfileVersion":3,"packages":{"":{"name":"root"},"node_modules/a":{"version":"1.2.6"},"node_modules/a/node_modules/@scope/b":{"version":"2.0.0"}}}';if(!$script:deps.ContainsKey('npm|a|1.2.6') -or !$script:deps.ContainsKey('npm|@scope/b|2.0.0')){throw 'npm lockfile self-test failed'};if((Incident 'A malicious peer causes memory exhaustion') -or (Incident 'A malicious attacker exploits a vulnerability') -or !(Incident 'The package was compromised') -or !(IsMal @{id='GHSA-test';aliases=@('MAL-test')})){throw 'Malware classification self-test failed'};if((RangeAllows '>=7.0' '6.9') -or !(RangeAllows '>=7.0' '8.2')){throw 'Range self-test failed'};ParseManifest 'sbom.json' '{"bomFormat":"CycloneDX","components":[{"purl":"pkg:pypi/sample@1.2.6"}]}';if(!$script:deps.ContainsKey('PyPI|sample|1.2.6')){throw 'SBOM self-test failed'};ParseManifest 'pyproject.toml' "[project]`ndependencies = ['demo==1.2.6', 'other>=2']";if(!$script:deps.ContainsKey('PyPI|demo|1.2.6')){throw 'pyproject self-test failed'};ParseManifest 'tests/fixtures/sbom.json' '{"bomFormat":"CycloneDX","components":[{"purl":"pkg:npm/fixture@1.0.0"}]}';if($script:deps['npm|fixture|1.0.0'].Context -ne 'Supplemental'){throw 'Context self-test failed'};if((RateMessage @{'X-RateLimit-Remaining'='0';'X-RateLimit-Limit'='60';'X-RateLimit-Reset'='1796427004'} 403) -notmatch 'remaining: 0/60'){throw 'Rate limit self-test failed'};if((RateMessage @{} 403) -notmatch 'not confirmed'){throw 'Forbidden self-test failed'};if((RowColor 'Reported malicious match') -ne '#FCE0E0'){throw 'Row color self-test failed'};if((GitHubAuthHeaders ([uri]'https://api.github.com/rate_limit') 'dummy').Authorization -ne 'Bearer dummy' -or (GitHubAuthHeaders ([uri]'https://api.osv.dev/v1/query') 'dummy').Count -ne 0 -or (GitHubAuthHeaders ([uri]'https://api.github.com.example.org/') 'dummy').Count -ne 0){throw 'Credential scope self-test failed'};if(!(ValidSourceUrl 'https://registry.npmjs.org/') -or (ValidSourceUrl 'https://user:secret@registry.npmjs.org/') -or (ValidSourceUrl 'https://registry.npmjs.org/?token=secret') -or 'registry.npmjs.org.example.org' -in @(RegistryHosts 'npm')){throw 'Source validation self-test failed'};Write-Output 'Package source validation self-tests passed';Write-Output 'Parser and malware classification self-tests passed';return}
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
# Application diagnostics: deliberately omit exception messages, arguments, paths and assessment content.
$script:appDiagPath=$null;$script:appClosing=$false;$script:appFault=$false
try {
 $diagRoot=Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'ISO-Malicious-Software-Intelligence-Diagnostics'
 [void][IO.Directory]::CreateDirectory($diagRoot)
 $script:appDiagPath=Join-Path $diagRoot ('Application-v1.3.29-'+(Get-Date -Format 'yyyyMMdd-HHmmss')+'-'+$PID+'-'+[guid]::NewGuid().ToString('N').Substring(0,8)+'.log')
}catch{Write-Warning 'Application diagnostic directory unavailable.'}
function Write-AppDiagnostic([string]$event,[string]$detail='') {
 if(!$script:appDiagPath){return}
 try{[IO.File]::AppendAllText($script:appDiagPath,([DateTime]::UtcNow.ToString('o')+' | '+$event+' | '+$detail+[Environment]::NewLine),[Text.Encoding]::UTF8)}catch{}
}
function Write-AppFault([string]$area,$record){
 $script:appFault=$true
 try{ $detail=$area+' | line='+$record.InvocationInfo.ScriptLineNumber;$ex=$record.Exception;for($i=0;$ex -and $i -lt 8;$i++){$detail+=' | exception'+$i+'='+$ex.GetType().FullName+' | hresult='+$ex.HResult;$ex=$ex.InnerException};Write-AppDiagnostic 'ERROR' $detail }catch{}
}
Write-AppDiagnostic 'START' ('PID='+$PID+' | PS='+$PSVersionTable.PSVersion+' | host='+$Host.Name+' | hostVersion='+$Host.Version+' | apartment='+[Threading.Thread]::CurrentThread.GetApartmentState())
try{$p=[Diagnostics.Process]::GetCurrentProcess();try{Write-AppDiagnostic 'PROCESS' ('startedUtc='+$p.StartTime.ToUniversalTime().ToString('o'))}finally{$p.Dispose()}}catch{Write-AppFault 'Process identity' $_}
# Best-effort retention of application logs only. Never delete logs belonging to a live PID.
function Invoke-AppLogRetention {
 if(!$script:appDiagPath){return}
 try {
  $root=Get-Item -LiteralPath (Split-Path -Parent $script:appDiagPath) -Force
  for($ancestor=$root;$ancestor;$ancestor=$ancestor.Parent){if($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint){return}}
  $logs=@(Get-ChildItem -LiteralPath $root.FullName -File -Force | Where-Object {$_.Name -match '^Application-v\d+\.\d+\.\d+-\d{8}-\d{6}-\d+-[a-f0-9]{8}\.log$' -and !($_.Attributes -band [IO.FileAttributes]::ReparsePoint)} | Sort-Object LastWriteTimeUtc)
  $total=0L;foreach($entry in $logs){$total+=$entry.Length}
  $cutoff=[DateTime]::UtcNow.AddDays(-30);$removed=0
  foreach($entry in $logs){
   if($entry.FullName -eq $script:appDiagPath){continue}
   if($entry.LastWriteTimeUtc -ge $cutoff -and $total -le 50MB){continue}
   if($entry.Name -notmatch '-(\d+)-[a-f0-9]{8}\.log$'){continue};$ownerPid=[int]$Matches[1]
   if(Get-Process -Id $ownerPid -ErrorAction SilentlyContinue){continue}
   try {
    $fresh=Get-Item -LiteralPath $entry.FullName -Force
    if($fresh.Attributes -band [IO.FileAttributes]::ReparsePoint){continue}
    if($fresh.LastWriteTimeUtc -ne $entry.LastWriteTimeUtc -or $fresh.Length -ne $entry.Length){continue}
    Remove-Item -LiteralPath $fresh.FullName -ErrorAction Stop
    $total-=$fresh.Length;$removed++
   }catch{Write-AppDiagnostic 'RETENTION' 'A log could not be removed; retained.'}
  }
  Write-AppDiagnostic 'RETENTION' ('removed='+$removed+' | remainingBytes='+$total+' | targetBytes='+50MB)
 }catch{Write-AppDiagnostic 'RETENTION' 'Maintenance unavailable; logs retained.'}
}
Invoke-AppLogRetention
function Open-AppDiagnostic([switch]$Folder){
 try{
  if(!$script:appDiagPath){throw 'Unavailable'}
  $target=if($Folder){Split-Path -Parent $script:appDiagPath}else{$script:appDiagPath}
  if(!(Test-Path -LiteralPath $target)){throw 'Unavailable'}
  if($Folder){Start-Process -FilePath explorer.exe -ArgumentList ('"'+$target+'"')}else{Start-Process -FilePath notepad.exe -ArgumentList ('"'+$target+'"')}
 }catch{[void][Windows.Forms.MessageBox]::Show('Application diagnostic log or folder is unavailable.','Application diagnostics')}
}
# Route unhandled UI exceptions to the enclosing dialog catch rather than silently continuing.
try{[Windows.Forms.Application]::SetUnhandledExceptionMode([Windows.Forms.UnhandledExceptionMode]::ThrowException,$true);Write-AppDiagnostic 'EXCEPTION_MODE' 'Thread exception mode configured'}catch{Write-AppFault 'Exception mode setup' $_;Write-AppDiagnostic 'EXCEPTION_MODE' 'Configuration unavailable; use a fresh PowerShell process'}
[Windows.Forms.Application]::EnableVisualStyles()
function Clear-MsiControls($panel){
 $panel.SuspendLayout()
 try{foreach($child in @($panel.Controls)){$panel.Controls.Remove($child);$child.Dispose()}}finally{$panel.ResumeLayout($false)}
}

$form=New-Object Windows.Forms.Form;$form.Text='ISO Malicious Software Intelligence v1.3.29';$form.Font=New-Object Drawing.Font('Segoe UI',11);$form.Size=New-Object Drawing.Size(1350,900);$form.MinimumSize=New-Object Drawing.Size(850,650);$form.StartPosition='CenterScreen'
$tabs=New-Object Windows.Forms.TabControl;$tabs.ShowToolTips=$false;$tabs.Dock='Fill';$form.Controls.Add($tabs)
$tabs.Font=New-Object Drawing.Font('Segoe UI',11,[Drawing.FontStyle]::Bold)
$tabs.Padding=New-Object Drawing.Point(12,4)
$about=New-Object Windows.Forms.TabPage('About && Assessment Scope')
$a=New-Object Windows.Forms.TabPage('Assessment');$b=New-Object Windows.Forms.TabPage('Results');$tabs.TabPages.AddRange(@($about,$a,$b))
# Keep page content at the original font; only tab headers are enlarged.
foreach($page in @($about,$a,$b)){$page.Font=$form.Font}
$about.BackColor=[Drawing.Color]::White
$about.Padding=New-Object Windows.Forms.Padding(10)
$aboutPanel=New-Object Windows.Forms.Panel
$aboutPanel.Dock='Fill';$aboutPanel.AutoScroll=$true;$about.Controls.Add($aboutPanel)
$aboutLayout=New-Object Windows.Forms.TableLayoutPanel
$aboutLayout.Dock='Top';$aboutLayout.AutoSize=$true;$aboutLayout.AutoSizeMode='GrowAndShrink';$aboutLayout.ColumnCount=1;$aboutLayout.RowCount=0
[void]$aboutLayout.ColumnStyles.Add((New-Object Windows.Forms.ColumnStyle([Windows.Forms.SizeType]::Percent,100)))
$aboutPanel.Controls.Add($aboutLayout)
function AddAboutControl($control){
 $index=$aboutLayout.RowCount;$aboutLayout.RowCount=$index+1
 [void]$aboutLayout.RowStyles.Add((New-Object Windows.Forms.RowStyle([Windows.Forms.SizeType]::AutoSize)))
 $control.Dock='Top';$aboutLayout.Controls.Add($control,0,$index)
}
function AddAboutLabel([string]$content,[int]$size=11,[bool]$heading=$false){
 $label=New-Object Windows.Forms.Label
 $label.AutoSize=$true;$label.Text=$content;$label.Margin=New-Object Windows.Forms.Padding(0,2,0,4)
 $style=if($heading){[Drawing.FontStyle]::Bold}else{[Drawing.FontStyle]::Regular}
 $label.Font=New-Object Drawing.Font('Segoe UI',$size,$style)
 $label.ForeColor=if($heading){[Drawing.Color]::FromArgb(23,54,90)}else{[Drawing.Color]::FromArgb(23,35,52)}
 $label.MaximumSize=New-Object Drawing.Size([Math]::Max(200,($aboutPanel.ClientSize.Width-24)),0)
 AddAboutControl $label
}
AddAboutLabel 'ISO Malicious Software Intelligence Utility' 11 $true
AddAboutLabel 'About & Assessment Scope | Version 1.3.29'
AddAboutLabel 'Export Assessment Results saves all result rows locally as HTML (default), CSV (rows only), or JSON. HTML and JSON include summary and manual research status. Review exports before sharing.'
AddAboutLabel '1. Purpose' 11 $true
AddAboutLabel 'This utility helps Information Security Officers (ISO) identify reported malware, compromised packages and software supply chain risk indicators before departmental software adoption.'
AddAboutLabel 'Two assessment modes are available: public GitHub repository assessment and individual package assessment using an ecosystem, package name and exact version. Results support preliminary security risk evaluation and follow-up research.'
AddAboutLabel '2. Intelligence Sources' 11 $true
AddAboutLabel 'The utility leverages multiple intelligence sources to identify reported malicious software and supporting security evidence.'
$aboutGrid=New-Object Windows.Forms.DataGridView
$aboutGrid.ShowCellToolTips=$false
$aboutGrid.ReadOnly=$true;$aboutGrid.AllowUserToAddRows=$false;$aboutGrid.AllowUserToDeleteRows=$false;$aboutGrid.AllowUserToResizeRows=$false;$aboutGrid.RowHeadersVisible=$false
$aboutGrid.BackgroundColor=[Drawing.Color]::White;$aboutGrid.BorderStyle='FixedSingle';$aboutGrid.AutoSizeColumnsMode='Fill';$aboutGrid.AutoSizeRowsMode='AllCells';$aboutGrid.ScrollBars='None'
$aboutGrid.TabStop=$false;$aboutGrid.MultiSelect=$false;$aboutGrid.DefaultCellStyle.SelectionBackColor=[Drawing.Color]::White;$aboutGrid.DefaultCellStyle.SelectionForeColor=[Drawing.Color]::FromArgb(23,35,52)
$aboutGrid.DefaultCellStyle.WrapMode='True';$aboutGrid.DefaultCellStyle.Alignment='TopLeft';$aboutGrid.DefaultCellStyle.Padding=New-Object Windows.Forms.Padding(6)
$aboutGrid.ColumnHeadersDefaultCellStyle.WrapMode='True';$aboutGrid.ColumnHeadersHeightSizeMode='AutoSize';$aboutGrid.EnableHeadersVisualStyles=$false
$aboutGrid.ColumnHeadersDefaultCellStyle.BackColor=[Drawing.Color]::FromArgb(232,239,247);$aboutGrid.ColumnHeadersDefaultCellStyle.ForeColor=[Drawing.Color]::FromArgb(23,54,90)
$aboutGrid.ColumnHeadersDefaultCellStyle.Font=New-Object Drawing.Font('Segoe UI',11,[Drawing.FontStyle]::Bold)
foreach($spec in @(@('Source','Intelligence source',28),@('Method','Method',18),@('Description','How it is leveraged',54))){
 $column=New-Object Windows.Forms.DataGridViewTextBoxColumn;$column.Name=$spec[0];$column.HeaderText=$spec[1];$column.FillWeight=$spec[2];$column.SortMode='NotSortable';[void]$aboutGrid.Columns.Add($column)
}
[void]$aboutGrid.Rows.Add('OSV (Open Source Vulnerabilities)','Automated','Queries package names and versions, and Git commit identifiers for repository assessments, to identify reported malware and compromise indicators.')
[void]$aboutGrid.Rows.Add('OpenSSF Malicious Packages','Automated via OSV','Identifies documented malicious packages through MAL advisory records.')
[void]$aboutGrid.Rows.Add('GitHub Advisory Database','Automated','Queries malware-specific advisories associated with package names and versions.')
[void]$aboutGrid.Rows.Add('GitHub Repository Security Advisories','Automated','Reviews published repository advisories for reported malicious activity or compromise.')
[void]$aboutGrid.Rows.Add('GitHub Issues and Pull Requests','Automated','Searches public repository discussions for malware, compromise and supply chain attack indicators. Results are treated as research leads.')
[void]$aboutGrid.Rows.Add('OpenSSF Scorecard','Automated','Retrieves repository security posture information to support supply chain risk evaluation. Not direct malware evidence.')
[void]$aboutGrid.Rows.Add('GitHub Repository Metadata','Automated','Retrieves repository identity, commit information and reported signature verification status.')
[void]$aboutGrid.Rows.Add('GitHub Dependency Graph SBOM','Automated','Retrieves available default-branch dependency inventory as supplemental evidence; additional identifiable versions are screened for reported malware. Exact revision and completeness are not verified.')
[void]$aboutGrid.Rows.Add('Official Package Registries','Automated','Checks whether the requested package version is listed and retrieves available registry metadata. Does not verify the acquired file.')
[void]$aboutGrid.Rows.Add('Published Package Hashes','Automated','Retrieves official registry hashes for reputation research. Actual artifact integrity is not independently verified.')
[void]$aboutGrid.Rows.Add('Package Metadata Intelligence','Automated','Reviews available publication dates, publisher, source and selected installation declarations. Amber indicators require review, not proof of malware. Coverage varies by ecosystem.')
[void]$aboutGrid.Rows.Add('Google Search','Manual','Generates targeted search queries to help assessors discover additional malware reports, security research and supply chain incidents.')
[void]$aboutGrid.Rows.Add('VirusTotal','Manual','For individual package assessments, provides available SHA-1 or SHA-256 published hashes. Select the intended file, copy its hash or open VirusTotal for manual reputation research. Repository assessments also support declared SHA-256 container image digests for manual research. No file uploads.')
AddAboutControl $aboutGrid
AddAboutLabel 'Intelligence sources may reference the same underlying incident. Findings should be validated for accuracy, applicability and relevance before determining that software is malicious.'
AddAboutLabel '3. Security by Design and Limitations' 11 $true
AddAboutLabel 'The utility uses read-only API inspection. It does not clone repositories, download package artifacts, install packages, compile or execute third-party code, or upload files to VirusTotal.'
AddAboutLabel 'GitHub malware batch hits are verified using exact package/version queries. Explicit OSV aliases for the same package version are consolidated, retaining GitHub corroboration in the detail.'
AddAboutLabel 'Repeated GitHub public research leads are consolidated by URL. Advisory aliases are displayed as readable identifiers. Manifest ranges remain separate because a matching package name alone does not establish the selected direct dependency version.'
AddAboutLabel 'Maven and Gradle static inspection supports limited literal declarations, local Maven version properties and supplemental Gradle literal property candidates. Maven Central retrieval is bounded to 64 unique coordinates. Limited Maven Central parent/BOM metadata resolution is supported; local parents, profiles, dynamic versions and complete build graphs are not resolved. Central managed candidates are supplemental and do not establish effective build versions. Unsupported SBOM identities and GitHub Actions remain coverage limitations.'
AddAboutLabel 'Static npm lockfile inspection supports versions 1, 2 and 3, including nested v1 dependency records. Manifest version ranges remain separately reported; lockfile entries are not proof of installed artifacts.'
AddAboutLabel 'The utility focuses on reported malware and risk indicators. It is not a malware scanner or a full software composition analysis (SCA) tool. It does not resolve all dependency versions or independently verify artifact integrity. GitHub SBOM data may expand dependency coverage but does not establish a complete dependency graph. Unknown malware and uninspected code may not be detected.'
AddAboutLabel 'Published hashes support reputation research only. Multiple files may exist for one package version; confirm the intended file with the requester or a technical resource. Git commit identifiers are not file hashes. VirusTotal research is manual and supports compatible published package hashes and declared SHA-256 container image digests. Container digests identify manifests or indexes, not individual files. No record does not mean malware-free; image contents are not scanned.'
AddAboutLabel 'Review security concerns and incomplete checks. If installation behavior or other technical evidence is unclear, coordinate with a technical resource before approval. Record assessment decisions in the existing departmental process; exports and manual research review status support documentation but do not record departmental approval decisions.'
AddAboutLabel 'The absence of known malicious intelligence does not establish that software is malware-free or approved for departmental use.' 11 $true
AddAboutLabel 'This utility supplements, rather than replaces, existing departmental security assessment and approval processes.'
AddAboutLabel 'Application diagnostics' 11 $true
AddAboutLabel 'Local diagnostic logs record application lifecycle, memory and handle counts every 60 seconds. No assessment content or credentials are intentionally recorded. Startup retention: 30 days, best-effort 50 MB; logs associated with running processes are retained.'
$diagButtons=New-Object Windows.Forms.FlowLayoutPanel;$diagButtons.AutoSize=$true;$diagButtons.WrapContents=$true
foreach($caption in @('Open Diagnostic Log','Open Diagnostic Log Folder')){
 $btn=New-Object Windows.Forms.Button;$btn.Text=$caption;$btn.AutoSize=$true;$diagButtons.Controls.Add($btn)
 if($caption -eq 'Open Diagnostic Log'){$btn.Add_Click({Open-AppDiagnostic})}else{$btn.Add_Click({Open-AppDiagnostic -Folder})}
}
AddAboutControl $diagButtons
# Explicit row height prevents TableLayoutPanel AutoSize from clipping the grid.
$aboutGridRow=$aboutLayout.GetRow($aboutGrid)
$aboutLayout.RowStyles[$aboutGridRow].SizeType=[Windows.Forms.SizeType]::Absolute
$script:resizingAbout=$false
function ResizeAboutContent {
 if($script:resizingAbout -or !$about.Visible){return}
 $script:resizingAbout=$true
 try {
  $width=[Math]::Max(200,($aboutPanel.ClientSize.Width-[Windows.Forms.SystemInformation]::VerticalScrollBarWidth-8))
  foreach($control in $aboutLayout.Controls){if($control -is [Windows.Forms.Label]){$control.MaximumSize=New-Object Drawing.Size($width,0)}}
  $aboutLayout.PerformLayout()
  $aboutGrid.AutoResizeColumnHeadersHeight()
  $aboutGrid.AutoResizeRows([Windows.Forms.DataGridViewAutoSizeRowsMode]::AllCells)
  $height=$aboutGrid.ColumnHeadersHeight+8
  foreach($gridRow in $aboutGrid.Rows){$height+=$gridRow.Height}
  $aboutLayout.RowStyles[$aboutGridRow].Height=$height+$aboutGrid.Margin.Vertical
  $aboutGrid.Height=$height
  $aboutLayout.PerformLayout()
  $aboutGrid.ClearSelection()
 } finally {$script:resizingAbout=$false}
}
$aboutGrid.Add_SelectionChanged({if($aboutGrid.SelectedCells.Count -gt 0){$aboutGrid.ClearSelection()}})
$aboutPanel.Add_Resize({ResizeAboutContent})
$aboutGrid.Add_ColumnWidthChanged({ResizeAboutContent})
$about.Add_VisibleChanged({if($about.Visible){ResizeAboutContent}})
$tabs.Add_SelectedIndexChanged({if($tabs.SelectedTab -eq $about){ResizeAboutContent}})
$form.Add_Shown({ResizeAboutContent})
$tabs.SelectedTab=$a
$p=New-Object Windows.Forms.FlowLayoutPanel;$p.Dock='Fill';$p.FlowDirection='TopDown';$p.WrapContents=$false;$p.AutoScroll=$true;$p.Padding=New-Object Windows.Forms.Padding(8);$a.Controls.Add($p)
function Label($parent,$text){$l=New-Object Windows.Forms.Label;$l.AutoSize=$true;$l.Text=$text;$parent.Controls.Add($l)}
function TextBox($parent,$width=850){$t=New-Object Windows.Forms.TextBox;$t.Width=$width;$parent.Controls.Add($t);$t}
function Button($parent,$text){$x=New-Object Windows.Forms.Button;$x.AutoSize=$true;$x.Text=$text;$parent.Controls.Add($x);$x}
Label $p 'Assessment mode';$mode=New-Object Windows.Forms.ComboBox;$mode.DropDownStyle='DropDownList';$mode.Width=440;$mode.Items.AddRange(@('GitHub Repository Assessment','Individual Package Assessment'));$mode.SelectedIndex=0;$mode.Margin=New-Object Windows.Forms.Padding(3,3,3,4);$p.Controls.Add($mode)
$repoFields=New-Object Windows.Forms.FlowLayoutPanel;$repoFields.FlowDirection='TopDown';$repoFields.WrapContents=$false;$repoFields.AutoSize=$true;$repoFields.AutoSizeMode='GrowAndShrink';$repoFields.Margin=New-Object Windows.Forms.Padding(0);$p.Controls.Add($repoFields)
Label $repoFields 'Public GitHub repository URL';$url=TextBox $repoFields;Label $repoFields 'Branch / tag / commit (optional)';$ref=TextBox $repoFields 420
$packageFields=New-Object Windows.Forms.FlowLayoutPanel;$packageFields.FlowDirection='TopDown';$packageFields.WrapContents=$false;$packageFields.AutoSize=$true;$packageFields.AutoSizeMode='GrowAndShrink';$packageFields.Margin=New-Object Windows.Forms.Padding(0);$p.Controls.Add($packageFields)
Label $packageFields 'Individual package ecosystem';$eco=New-Object Windows.Forms.ComboBox;$eco.DropDownStyle='DropDownList';$eco.Items.AddRange(@('npm','PyPI','NuGet','Maven','Go','RubyGems','crates.io','Packagist'));$eco.SelectedIndex=0;$eco.Margin=New-Object Windows.Forms.Padding(3,3,3,4);$packageFields.Controls.Add($eco)
Label $packageFields 'Individual package name';$pkg=TextBox $packageFields 420;Label $packageFields 'Exact package version';$ver=TextBox $packageFields 220
Label $packageFields 'Package acquisition source (confirm intended source)';$acq=New-Object Windows.Forms.ComboBox;$acq.DropDownStyle='DropDownList';$acq.Width=440;$acq.Margin=New-Object Windows.Forms.Padding(3,3,3,4);$acq.Items.AddRange(@('Official Public Registry','Third-Party Registry / Mirror','Unknown / Not Provided'));$acq.SelectedIndex=0;$packageFields.Controls.Add($acq)
Label $packageFields 'Source URL (optional; HTTPS; no credentials or query strings)';$sourceUrl=TextBox $packageFields
function UpdateOfficialSourceUrl {
 $sourceUrl.ReadOnly=($acq.Text -eq 'Official public registry')
 if($sourceUrl.ReadOnly){$sourceUrl.Text=[string](OfficialRegistryUrl $eco.Text)}
}
$acq.Add_SelectedIndexChanged({$sourceUrl.Clear();UpdateOfficialSourceUrl})
$eco.Add_SelectedIndexChanged({UpdateOfficialSourceUrl})
UpdateOfficialSourceUrl
$acq.Enabled=$false;$sourceUrl.Enabled=$false
$eco.Enabled=$false;$pkg.Enabled=$false;$ver.Enabled=$false;$packageFields.Visible=$false;$mode.Add_SelectedIndexChanged({$manualMode=$mode.SelectedIndex -eq 1;$packageFields.Visible=$manualMode;$repoFields.Visible=!$manualMode;$eco.Enabled=$manualMode;$pkg.Enabled=$manualMode;$ver.Enabled=$manualMode;$acq.Enabled=$manualMode;$sourceUrl.Enabled=$manualMode;$url.Enabled=!$manualMode;$ref.Enabled=!$manualMode})
Label $p 'Read-only API inspection: no cloning, builds, package managers or Veracode credentials.'
Label $p 'Public identifiers go to GitHub, OSV and OpenSSF; no malware-free certification.'
Label $p 'GitHub API authentication (optional)'
$auth=New-Object Windows.Forms.CheckBox;$auth.Text='Use GitHub Personal Access Token (session only)';$auth.AutoSize=$true;$p.Controls.Add($auth)
$patRow=New-Object Windows.Forms.FlowLayoutPanel;$patRow.AutoSize=$true;$patRow.WrapContents=$false;$patRow.Margin=New-Object Windows.Forms.Padding(0);$p.Controls.Add($patRow)
$pat=TextBox $patRow 420;$pat.UseSystemPasswordChar=$true;$pat.Enabled=$false
$auth.Add_CheckedChanged({$pat.Enabled=$auth.Checked;if(!$auth.Checked){$pat.Clear();$script:githubToken=''};$script:coreBlocked='';$script:blobCache=@{}})
function SetGitHubCredential {
 $script:githubToken='';$script:coreBlocked='';$script:blobCache=@{}
 if($auth.Checked){$value=$pat.Text.Trim();if($value -notmatch '^(github_pat_|ghp_)[A-Za-z0-9_]+$'){throw 'Enter a valid GitHub PAT in the masked field.'};$script:githubToken=$value}
}
$test=Button $patRow 'Test GitHub Connection'
$test.Add_Click({$test.Enabled=$false;$form.UseWaitCursor=$true;try{SetGitHubCredential;if($script:githubToken){$null=Api 'https://api.github.com/user'};CheckGitHubBudget;[void][Windows.Forms.MessageBox]::Show($script:budget,'GitHub connection successful')}catch{[void][Windows.Forms.MessageBox]::Show($_.Exception.Message,'GitHub connection test')}finally{$script:githubToken='';$test.Enabled=$true;$form.UseWaitCursor=$false}})
$form.Add_FormClosed({$script:githubToken='';$pat.Clear();$script:blobCache=@{}})
$run=Button $p 'Run Intelligence Assessment';$status=New-Object Windows.Forms.Label;$status.AutoSize=$true;$p.Controls.Add($status)
$progress=New-Object Windows.Forms.ProgressBar;$progress.Width=440;$progress.Height=22;$progress.Style='Marquee';$progress.MarqueeAnimationSpeed=35;$progress.Visible=$false;$p.Controls.Add($progress)
$layout=New-Object Windows.Forms.SplitContainer;$layout.Dock='Fill';$layout.Orientation='Horizontal';$layout.SplitterWidth=7;$b.Controls.Add($layout)
$script:resultsSplitInitialized=$false
$layout.Add_SizeChanged({if(!$script:resultsSplitInitialized -and $layout.ClientSize.Height -gt 300){$layout.SplitterDistance=[int](($layout.ClientSize.Height-$layout.SplitterWidth)*0.65);$script:resultsSplitInitialized=$true}})
$grid=New-Object Windows.Forms.DataGridView;$grid.ShowCellToolTips=$false;$grid.Dock='Fill';$grid.ReadOnly=$true;$grid.AllowUserToAddRows=$false;$grid.AutoSizeColumnsMode='None';$grid.ColumnHeadersDefaultCellStyle.Font=New-Object Drawing.Font('Segoe UI',11,[Drawing.FontStyle]::Bold);$grid.ColumnHeadersHeightSizeMode='AutoSize';$grid.ColumnHeadersDefaultCellStyle.Padding=New-Object Windows.Forms.Padding(4,3,4,3);$grid.ColumnHeadersDefaultCellStyle.WrapMode='True';$grid.AutoSizeRowsMode='None';$grid.RowTemplate.Height=28;$grid.DefaultCellStyle.WrapMode='False';$grid.AllowUserToResizeRows=$false;$gridPanel=New-Object Windows.Forms.TableLayoutPanel;$gridPanel.Dock='Fill';$gridPanel.RowCount=3;$gridPanel.ColumnCount=1;[void]$gridPanel.RowStyles.Add((New-Object Windows.Forms.RowStyle('AutoSize')));[void]$gridPanel.RowStyles.Add((New-Object Windows.Forms.RowStyle('Percent',100)));$layout.Panel1.Controls.Add($gridPanel)
$legend=New-Object Windows.Forms.FlowLayoutPanel;$legend.Dock='Fill';$legend.AutoSize=$true;$legend.WrapContents=$true
foreach($entry in @(@('Reported malicious match','Security concern'),@('Registry version found','Successful check'),@('Risk indicator','Review recommended'),@('Partial','Information / Incomplete'))){$chip=New-Object Windows.Forms.Label;$chip.AutoSize=$true;$chip.Padding=New-Object Windows.Forms.Padding(3);$chip.BackColor=[Drawing.ColorTranslator]::FromHtml((RowColor $entry[0]));$chip.ForeColor=[Drawing.Color]::Black;$chip.Text=$entry[1];$legend.Controls.Add($chip)}
$gridPanel.RowStyles.Clear();[void]$gridPanel.RowStyles.Add((New-Object Windows.Forms.RowStyle('AutoSize')));[void]$gridPanel.RowStyles.Add((New-Object Windows.Forms.RowStyle('AutoSize')));[void]$gridPanel.RowStyles.Add((New-Object Windows.Forms.RowStyle('Percent',100)))
$resultTools=New-Object Windows.Forms.FlowLayoutPanel;$resultTools.Dock='Fill';$resultTools.AutoSize=$true;$resultTools.WrapContents=$true;$gridPanel.Controls.Add($resultTools,0,0)
$gridPanel.Controls.Add($legend,0,1);$gridPanel.Controls.Add($grid,0,2)
$m=New-Object Windows.Forms.FlowLayoutPanel;$m.Dock='Fill';$m.FlowDirection='TopDown';$m.WrapContents=$false;$m.AutoScroll=$true;$layout.Panel2.Controls.Add($m)
$filter=New-Object Windows.Forms.ComboBox;$filter.DropDownStyle='DropDownList';$filter.Width=400;$filter.Items.AddRange(@('All results','Security concerns','Assessment limitations and failures','Research and information'));$filter.SelectedIndex=0;$resultTools.Controls.Add($filter)

$script:resultSortColumn=$null
$script:resultSortDescending=$false
function RefreshGrid {$list=New-Object System.Collections.ArrayList;foreach($r in $script:displayRows){$mal=$r.Status -in @('Reported malicious match','Potential match','Risk indicator');$cov=$r.Source -eq 'Assessment Limitation' -or $r.Status -in @('Partial','Not supported','Unavailable','Failed','Rate limit exceeded','Skipped');if($filter.SelectedIndex -eq 0 -or ($filter.SelectedIndex -eq 1 -and $mal) -or ($filter.SelectedIndex -eq 2 -and $cov) -or ($filter.SelectedIndex -eq 3 -and !$mal -and !$cov)){[void]$list.Add($r)}};if($script:resultSortColumn){$sortProperty=$script:resultSortColumn;$sorted=@($list | Sort-Object -Property $sortProperty -Descending:$script:resultSortDescending);$list=New-Object System.Collections.ArrayList;foreach($row in $sorted){[void]$list.Add($row)}};$grid.DataSource=$null;$grid.DataSource=$list;$widths=@{Source=220;Subject=260;Status=220;Detail=480;Advisory=170;Aliases=220;Reference=280;UTC=220;DetectionReason=300;Context=200;Evidence=300};foreach($column in $grid.Columns){if($widths.ContainsKey($column.Name)){$column.Width=$widths[$column.Name]};$column.SortMode=[Windows.Forms.DataGridViewColumnSortMode]::Programmatic;if($column.Name -eq $script:resultSortColumn){$column.HeaderCell.SortGlyphDirection=if($script:resultSortDescending){[Windows.Forms.SortOrder]::Descending}else{[Windows.Forms.SortOrder]::Ascending}}}}
$grid.Add_ColumnHeaderMouseClick({param($sender,$e) if($e.ColumnIndex -lt 0 -or $e.Button -ne [Windows.Forms.MouseButtons]::Left -or $script:busy){return};$name=$sender.Columns[$e.ColumnIndex].Name;if($script:resultSortColumn -eq $name){$script:resultSortDescending=!$script:resultSortDescending}else{$script:resultSortColumn=$name;$script:resultSortDescending=$false};RefreshGrid})
$grid.Add_CellFormatting({param($sender,$e)
 if($e.RowIndex -ge 0 -and $e.RowIndex -lt $sender.Rows.Count){$item=$sender.Rows[$e.RowIndex].DataBoundItem;if($item){$color=[Drawing.ColorTranslator]::FromHtml((RowColor $item.Status));$e.CellStyle.BackColor=$color;$e.CellStyle.SelectionBackColor=$color;$e.CellStyle.ForeColor=[Drawing.Color]::Black; $e.CellStyle.SelectionForeColor=[Drawing.Color]::Black;if($sender.Columns[$e.ColumnIndex].Name -eq 'Advisory' -and (AdvisoryUrl $item.Advisory)){$e.CellStyle.ForeColor=[Drawing.Color]::Navy;$e.CellStyle.SelectionForeColor=[Drawing.Color]::Navy;$e.CellStyle.Font=$script:advisoryFont}}}
})
$script:advisoryFont=New-Object Drawing.Font($grid.Font,[Drawing.FontStyle]::Underline)
$grid.Add_CellDoubleClick({param($sender,$e)
 if($e.RowIndex -lt 0 -or $e.RowIndex -ge $sender.Rows.Count){return}
 $item=$sender.Rows[$e.RowIndex].DataBoundItem;if(!$item){return}
 $detailText=(@(foreach($property in $item.PSObject.Properties){$property.Name+': '+[string]$property.Value}) -join "`r`n`r`n")
 $dialog=New-Object Windows.Forms.Form
 try {
  $dialog.Text='Result Details';$dialog.Font=$form.Font;$dialog.Size=New-Object Drawing.Size(850,600);$dialog.MinimumSize=New-Object Drawing.Size(480,320);$dialog.StartPosition='CenterParent'
  $body=New-Object Windows.Forms.TextBox;$body.Multiline=$true;$body.ReadOnly=$true;$body.WordWrap=$true;$body.ScrollBars='Vertical';$body.Dock='Fill';$body.Text=$detailText
  $bar=New-Object Windows.Forms.FlowLayoutPanel;$bar.Dock='Bottom';$bar.AutoSize=$true;$bar.WrapContents=$true
  $copy=Button $bar 'Copy Details';$copy.Tag=$detailText;$copy.Add_Click({param($sender,$e) try{[Windows.Forms.Clipboard]::SetText([string]$sender.Tag)}catch{[void][Windows.Forms.MessageBox]::Show('Unable to copy details. Select and copy the text manually.')}})
  $link=AdvisoryUrl $item.Advisory
  if($link){$open=Button $bar 'Open Advisory';$open.Tag=$link;$open.Add_Click({param($sender,$e) try{Start-Process ([string]$sender.Tag)}catch{[void][Windows.Forms.MessageBox]::Show('Unable to open advisory in browser.')}})}
  $close=Button $bar 'Close';$close.DialogResult='Cancel';$dialog.CancelButton=$close
  $dialog.Controls.Add($body);$dialog.Controls.Add($bar);[void]$dialog.ShowDialog($form)
 }finally{$dialog.Dispose()}
})

$hint=New-Object Windows.Forms.Label;$hint.AutoSize=$true;$hint.Text='Double-click a result row for details and advisory links.';$resultTools.Controls.Add($hint)
$filter.Add_SelectedIndexChanged({RefreshGrid})
$summary=New-Object Windows.Forms.Label;$summary.AutoSize=$true;$summary.Font=New-Object Drawing.Font('Segoe UI',11,[Drawing.FontStyle]::Bold);$summary.MaximumSize=New-Object Drawing.Size(1100,0);$m.Controls.Add($summary)
$exportButton=Button $resultTools 'Export Assessment Results';$exportButton.Enabled=$false
Label $m 'Manual Google research (opens default browser; no automatic scraping)';$research=New-Object Windows.Forms.FlowLayoutPanel;$research.Width=950;$research.Height=0;$research.Visible=$false;$research.AutoScroll=$true;$research.FlowDirection='TopDown';$research.WrapContents=$false;$m.Controls.Add($research)
$script:reviewChecks=@()
function ShowSearches {
 Clear-MsiControls $research;$script:reviewChecks=@()
 foreach($q in $script:searches){
  $line=New-Object Windows.Forms.FlowLayoutPanel;$line.Width=910;$line.AutoSize=$true;$line.AutoSizeMode='GrowAndShrink';$line.Margin=New-Object Windows.Forms.Padding(0);$line.WrapContents=$false
  $check=New-Object Windows.Forms.CheckBox;$check.Text='Reviewed';$check.AutoSize=$true;$check.Width=125;$check.Tag=$q;$line.Controls.Add($check);$script:reviewChecks+= $check
  $link=New-Object Windows.Forms.LinkLabel;$link.Text=if($q -match '^"(?:GHSA|MAL)-'){'Search advisory intelligence'}elseif($q -match '"compromised dependency" OR "malicious package"'){'Search dependency and supply chain incidents'}else{'Open comprehensive Google search'};$link.AccessibleDescription=$q;$link.Tag=$q;$link.AutoSize=$true;$line.Controls.Add($link)
  $link.Add_LinkClicked({param($sender,$eventArgs) Start-Process ('https://www.google.com/search?q='+(Enc $sender.Tag))})
  $research.Controls.Add($line)
 }
 $research.PerformLayout()
 $height=0;foreach($line in $research.Controls){$height+=$line.GetPreferredSize([Drawing.Size]::Empty).Height+$line.Margin.Vertical}
 $research.Height=[Math]::Min(120,$height)
 $research.Visible=($research.Controls.Count -gt 0)
}

Label $m 'Manual VirusTotal research (public software hashes only; no file uploads)'
$vtPanel=New-Object Windows.Forms.FlowLayoutPanel;$vtPanel.Width=950;$vtPanel.Height=180;$vtPanel.AutoScroll=$true;$vtPanel.FlowDirection='TopDown';$vtPanel.WrapContents=$false;$vtPanel.Visible=$false;$m.Controls.Add($vtPanel)
$script:vtReviews=@()
function VirusTotalUnavailableReason($target,$rows){
 if(!$target){return 'Assessment target was not verified. VirusTotal research was not performed.'}
 if($target.Mode -ne 'Manual package'){return 'No valid SHA-256 container image digest was identified in the assessed repository files. Git commit identifiers are not file hashes.'}
 $integrity=@($rows|Where-Object Source -eq 'Published package hashes')
 if(@($integrity|Where-Object {$_.Detail -match '^Official published hash: SHA-512 '}).Count){return 'No compatible published hash available. The official registry publishes SHA-512, which VirusTotal file hash lookup does not support. A compatible hash cannot be generated without the original artifact. No package was downloaded. Review any additional integrity coverage limitations in the results.'}
 if(@($integrity|Where-Object {$_.Status -in @('Unavailable','Failed','Rate limit exceeded')}).Count){return 'Hash retrieval was unsuccessful. Review the assessment results for details. VirusTotal research was not performed.'}
 if(@($integrity|Where-Object {$_.Detail -match 'not implemented'}).Count){return 'Published hash retrieval is not implemented for this ecosystem. VirusTotal research was not performed.'}
 return 'No compatible published checksum was retrieved for this package. Review assessment coverage and any skipped checks. VirusTotal research was not performed.'
}
function ShowVirusTotal {
 Clear-MsiControls $vtPanel;$script:vtReviews=@();$vtPanel.Visible=$true
 $candidates=@($script:rows|Where-Object Source -eq 'VirusTotal research candidate')
 if(!$script:target -or $script:target.Mode -ne 'Manual package'){$candidates=@()}
 if($script:target -and $script:target.Repository){$script:vtReviews=@(ContainerReputationCandidates $script:rows)}
 foreach($candidate in $candidates){
  $parts=$candidate.Detail -split ' ',2;$hash=ReputationHash $parts[1] $parts[0];if(!$hash){continue}
  $script:vtReviews+= [pscustomobject]@{Candidate=$candidate;Hash=$hash;Algorithm=$parts[0]}
 }
 if(!$script:vtReviews.Count){
  $message=New-Object Windows.Forms.Label;$message.AutoSize=$true;$message.MaximumSize=New-Object Drawing.Size(880,0);$message.Text='Not performed - '+(VirusTotalUnavailableReason $script:target $script:rows);$vtPanel.Controls.Add($message)
  $vtPanel.Height=[Math]::Max(60,($message.GetPreferredSize([Drawing.Size]::Empty).Height+20));return
 }
 $vtPanel.Height=170
 $ui=@{Index=-1}
 $guide=New-Object Windows.Forms.Label;$guide.AutoSize=$true;$guide.MaximumSize=New-Object Drawing.Size(800,0);$guide.Text="Downloadable files with compatible hashes: $($script:vtReviews.Count). Select each relevant file. Confirm the intended file with the requester or a technical resource if unknown.";if($script:target.Repository){$guide.Text="Container image digests available: $($script:vtReviews.Count). Select each image for manual research. Digests identify manifests or indexes, not individual files. No record does not mean malware-free. Image contents are not scanned."};$vtPanel.Controls.Add($guide)
 $ui.Select=New-Object Windows.Forms.ComboBox;$ui.Select.DropDownStyle='DropDownList';$ui.Select.Width=800;$ui.Select.Margin=New-Object Windows.Forms.Padding(3,3,3,4)
 foreach($item in $script:vtReviews){[void]$ui.Select.Items.Add(($item.Candidate.Subject+' | '+$item.Algorithm))};$vtPanel.Controls.Add($ui.Select)
 $ui.HashLabel=New-Object Windows.Forms.Label;$ui.HashLabel.AutoSize=$true;$ui.HashLabel.Margin=New-Object Windows.Forms.Padding(3,2,3,2);$vtPanel.Controls.Add($ui.HashLabel)
 $ui.Hash=TextBox $vtPanel 800;$ui.Hash.ReadOnly=$true;$ui.Hash.Margin=New-Object Windows.Forms.Padding(3,0,3,4);$ui.Hash.Font=New-Object Drawing.Font('Consolas',11)
 $buttons=New-Object Windows.Forms.FlowLayoutPanel;$buttons.Width=800;$buttons.Margin=New-Object Windows.Forms.Padding(0,0,0,3);$buttons.AutoSize=$true;$buttons.WrapContents=$false;$vtPanel.Controls.Add($buttons)
 $copy=Button $buttons 'Copy hash';$open=Button $buttons 'Open VirusTotal'
 foreach($control in @($ui.Select,$copy,$open)){$control.Tag=$ui}
 $ui.Select.Add_SelectedIndexChanged({param($sender,$e) $u=$sender.Tag;$u.Index=$sender.SelectedIndex;if($u.Index -lt 0){return};$item=$script:vtReviews[$u.Index];$u.HashLabel.Text=if($item.Candidate.Source -eq 'Container reference'){'Declared container digest (SHA-256; unverified)'}else{'Official published hash ('+$item.Algorithm+')'};$u.Hash.Text=$item.Hash})
 $copy.Add_Click({param($sender,$e) $u=$sender.Tag;if($u.Index -lt 0){return};try{[Windows.Forms.Clipboard]::SetText($script:vtReviews[$u.Index].Hash)}catch{[void][Windows.Forms.MessageBox]::Show('Unable to copy hash. Select and copy it manually.')}})
 $open.Add_Click({param($sender,$e) $u=$sender.Tag;if($u.Index -lt 0){return};$item=$script:vtReviews[$u.Index];$hash=ReputationHash $item.Hash $item.Algorithm;if($hash -and [Windows.Forms.MessageBox]::Show('Use only approved public software hashes. Do not upload files. Continue to VirusTotal?','External research','YesNo') -eq 'Yes'){try{Start-Process ('https://www.virustotal.com/gui/file/'+$hash)}catch{[void][Windows.Forms.MessageBox]::Show('Unable to open VirusTotal. Copy the hash for manual lookup.')}}})
 $ui.Select.SelectedIndex=0;$vtPanel.PerformLayout();$height=0;foreach($control in $vtPanel.Controls){$height+=$control.Height+$control.Margin.Vertical};$vtPanel.Height=$height+6
}
$script:busy=$false
$script:worker=$null
$script:workerHandle=$null
$script:progressState=[hashtable]::Synchronized(@{Stage='Preparing assessment';Cancel=$false})
$script:watch=New-Object Diagnostics.Stopwatch
$timer=New-Object Windows.Forms.Timer;$timer.Interval=200
$engineText=(Get-Content -LiteralPath $PSCommandPath -Raw) -replace "`r`n","`n"
$engineText=$engineText.Substring(0,$engineText.IndexOf("`nResetData`n"))
$workerCode=$engineText+@'

ResetData
$script:progressState=$sharedProgress
$script:githubToken=$inputToken
try{if($manualInput){AssessPackage $inputEco $inputName $inputVersion $inputKind $inputSourceUrl}else{Assess $inputUrl $inputRef}}catch{Gap 'Assessment' $_.Exception.Message}finally{$script:githubToken='';$inputToken='';$script:blobCache=@{}}
AnnotateResults
MergeAdvisoryResults
[pscustomobject]@{Rows=$script:rows;Deps=$script:deps;Ranges=$script:ranges;Target=$script:target;Searches=$script:searches;Budget=$script:budget}
'@
function ExportSafeText($value){
 $t=[string]$value
 if($pat.Text){$t=$t.Replace($pat.Text,'[redacted]')}
 $t=$t -replace '(?i)\b(?:gh[pousr]_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+)\b','[redacted]'
 $t=$t -replace '(?i)(https?://)[^/\s@]+@','$1[redacted]@'
 $t=$t -replace '(?i)(https?://[^\s<>"''?]+)\?[^\s<>"'']+','$1?[redacted]'
 return $t
}
function ExportHtmlText($v){[Net.WebUtility]::HtmlEncode([string]$v)}
# HTML-only reporting helpers. All dynamic cells use existing redaction and HTML encoding.
function AddDependencyHtmlTable($builder,$heading,$headers,$data){
 [void]$builder.Append('<h3>'+(ExportHtmlText $heading)+'</h3>')
 if(!@($data).Count){[void]$builder.Append('<p>None identified.</p>');return}
 [void]$builder.Append('<table><thead><tr>')
 foreach($header in $headers){[void]$builder.Append('<th>'+(ExportHtmlText $header)+'</th>')}
 [void]$builder.Append('</tr></thead><tbody>')
 foreach($entry in $data){
  [void]$builder.Append('<tr>')
  foreach($cell in $entry.Cells){[void]$builder.Append('<td>'+(ExportHtmlText (ExportSafeText $cell))+'</td>')}
  [void]$builder.Append('</tr>')
 }
 [void]$builder.Append('</tbody></table>')
}
function AddDependencyIdentificationHtml($builder){
 $exact=@($script:deps.Values|Where-Object Context -ne 'Supplemental'|Sort-Object Ecosystem,Name,Version)
 $supp=@($script:deps.Values|Where-Object Context -eq 'Supplemental'|Sort-Object Ecosystem,Name,Version)
 $ranges=@($script:ranges.Values|Sort-Object Ecosystem,Name,Range)
 $candidateMap=@{}
 foreach($d in $script:deps.Values){
  if($d.EvidencePaths -match 'managed candidate|property candidate'){
   $key="$($d.Ecosystem)|$($d.Name)"
   $candidateMap[$key]=@($candidateMap[$key])+@($d.Version)
  }
 }
 $with=@($ranges|Where-Object {$candidateMap.ContainsKey("$($_.Ecosystem)|$($_.Name)")}).Count
 [void]$builder.Append('<h2>Dependency Identification Summary</h2><p>Counts describe identified metadata, not malware findings or verified installed software.</p>')
 $metrics=@(
  [pscustomobject]@{Cells=@('Exact project/development versions',$exact.Count,'Specific package/version combinations identified from project or development metadata.')}
  [pscustomobject]@{Cells=@('Supplemental-only versions',$supp.Count,'Versions identified exclusively through supplemental metadata.')}
  [pscustomobject]@{Cells=@('Unresolved manifest declarations',$ranges.Count,'Exact effective version not established.')}
  [pscustomobject]@{Cells=@('With static candidates',$with,'Possible versions from managed or property metadata; effective version unverified.')}
  [pscustomobject]@{Cells=@('Without static candidates',($ranges.Count-$with),'No managed or property version candidate identified.')}
 )
 AddDependencyHtmlTable $builder '1. Identification breakdown' @('Classification','Count','Meaning') $metrics
 $ecos=@(foreach($g in ($exact|Group-Object Ecosystem|Sort-Object Name)){[pscustomobject]@{Cells=@($g.Name,$g.Count)}})
 AddDependencyHtmlTable $builder '2. Exact versions by ecosystem' @('Ecosystem','Unique package/version combinations') $ecos
 $sources=@(foreach($g in ($exact|Group-Object Evidence|Sort-Object Name)){[pscustomobject]@{Cells=@($g.Name,$g.Count)}})
 [void]$builder.Append('<p>Source counts use the primary recorded evidence path for each exact version, so each combination is counted once. Other evidence paths may also exist.</p>')
 AddDependencyHtmlTable $builder '3. Exact versions by primary evidence source' @('Source','Unique package/version combinations') $sources
 $suppRows=@(foreach($d in $supp){[pscustomobject]@{Cells=@($d.Ecosystem,$d.Name,$d.Version,($d.EvidencePaths -join '; '))}})
 $inventory=@(foreach($d in $exact){[pscustomobject]@{Cells=@($d.Ecosystem,$d.Name,$d.Version,$d.Context,($d.EvidencePaths -join '; '))}})
 [void]$builder.Append('<p>Each row represents a unique identified project/development package and version. Supplemental-only versions and unresolved declarations are listed separately below. Identification does not verify installation or malware-free status.</p>')
 AddDependencyHtmlTable $builder '4. Identified package inventory - exact project/development versions' @('Ecosystem','Package','Version','Context','Evidence') $inventory
 AddDependencyHtmlTable $builder '5. Supplemental-only dependency details' @('Ecosystem','Package','Version','Evidence') $suppRows
 $rangeRows=@(foreach($r in $ranges){
  $key="$($r.Ecosystem)|$($r.Name)"
  $versions=if($candidateMap.ContainsKey($key)){(@($candidateMap[$key]|Sort-Object -Unique) -join '; ')}else{'None identified'}
  [pscustomobject]@{Cells=@($r.Ecosystem,$r.Name,$r.Range,$versions,($r.EvidencePaths -join '; '))}
 })
 AddDependencyHtmlTable $builder '6. Unresolved dependency details' @('Ecosystem','Package','Declared requirement','Static version candidates (unverified)','Evidence') $rangeRows
 [void]$builder.Append('<h3>7. Assessment interpretation</h3><p>Unresolved declarations are assessment limitations, not malware findings. Static candidates are possible versions, not verified effective versions. Exact versions and unresolved declarations may overlap by package identity. Supplemental metadata may be incomplete or not revision-specific. No overall dependency coverage percentage is calculated. The complete dependency graph and actual installed versions remain unverified. Review the assessment results and limitations for the status of individual intelligence checks.</p>')
}
function ExportAssessmentResults {
 if($script:busy -or !$script:rows.Count){return}
 $dialog=New-Object Windows.Forms.SaveFileDialog
 $dialog.Filter='HTML report (*.html)|*.html|CSV results (*.csv)|*.csv|JSON report (*.json)|*.json';$dialog.FilterIndex=1;$dialog.AddExtension=$true;$dialog.OverwritePrompt=$true;$dialog.FileName='ISO-Malicious-Intelligence-v1.3.29-'+[datetime]::Now.ToString('yyyyMMdd-HHmmss')
 try{
  if($dialog.ShowDialog($form) -ne [Windows.Forms.DialogResult]::OK){return}
  $fields=@('Source','Subject','Status','Detail','Advisory','Aliases','Reference','UTC','DetectionReason','Context','Evidence')
  $records=@(foreach($r in $script:rows){$o=[ordered]@{};foreach($f in $fields){$v=if($f -eq 'Aliases'){FormatAdvisoryAliases $r.Aliases}else{$r.$f};$o[$f]=ExportSafeText $v};[pscustomobject]$o})
  $target=[ordered]@{};foreach($f in @('Mode','Repository','Revision','Commit','RepositoryID','UTC','Ecosystem','Name','Version','AcquisitionSource','SourceURL')){if($script:target -and $script:target.PSObject.Properties[$f]){$target[$f]=ExportSafeText $script:target.$f}}
  $researchRows=@(foreach($c in $script:reviewChecks){[pscustomobject]@{Query=(ExportSafeText $c.Tag);Reviewed=$c.Checked;URL=('https://www.google.com/search?q='+(Enc (ExportSafeText $c.Tag)))}})
  $hashes=@(foreach($v in $script:vtReviews){[pscustomobject]@{Artifact=(ExportSafeText $v.Candidate.Subject);Algorithm=$v.Algorithm;Hash=$v.Hash;ArtifactType=$(if($v.Candidate.Source -eq 'Container reference'){'Container manifest/index digest (declared, unverified)'}else{'Package file'});ResearchURL=('https://www.virustotal.com/gui/file/'+$v.Hash);ReviewStatus='Not recorded by utility'}})
  $scope='Static public metadata intelligence only; no repository cloning, build execution or dependency installation. Complete dependency graph, release binaries, unknown malware and effective build versions are not verified.'
  $report=[ordered]@{UtilityVersion='1.3.29';ExportUTC=[datetime]::UtcNow.ToString('o');Target=$target;Summary=(ExportSafeText $summary.Text);Scope=$scope;GoogleResearch=$researchRows;VirusTotal=$hashes;VirusTotalNote=$(if(!$hashes.Count){VirusTotalUnavailableReason $script:target $script:rows}else{if($script:target.Repository){'Manual container digest research only; no results recorded. Digests identify manifests or indexes, not individual files. No record does not mean malware-free. Image contents not scanned.'}else{'Manual research only; no results recorded'}});Results=$records}
  switch($dialog.FilterIndex){
   1 {$h=New-Object Text.StringBuilder;[void]$h.Append('<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src ''none''; style-src ''unsafe-inline''"><title>ISO Malware Intelligence Assessment</title><style>body{font:14px Segoe UI,Arial;margin:24px;color:#172334}table{border-collapse:collapse;width:100%}td,th{border:1px solid #cbd5e1;padding:7px;text-align:left;vertical-align:top;overflow-wrap:anywhere}th{background:#e8eff7}pre{white-space:pre-wrap;overflow-wrap:anywhere}tr:nth-child(even){background:#f1f5f9}</style></head><body><h1>ISO Malicious Software Intelligence v1.3.29</h1>');foreach($key in @('ExportUTC','Target','Summary','Scope','GoogleResearch','VirusTotal','VirusTotalNote')){[void]$h.Append('<h2>'+(ExportHtmlText $key)+'</h2><pre>'+(ExportHtmlText $(if($report[$key] -is [string]){$report[$key]}else{ConvertTo-Json -InputObject $report[$key] -Depth 8}))+'</pre>');if($key -eq 'Summary' -and $script:target.Repository){AddDependencyIdentificationHtml $h}};[void]$h.Append('<h2>All assessment results</h2><table><thead><tr>');foreach($f in $fields){[void]$h.Append('<th>'+$f+'</th>')};[void]$h.Append('</tr></thead><tbody>');foreach($r in $records){[void]$h.Append('<tr>');foreach($f in $fields){[void]$h.Append('<td>'+(ExportHtmlText $r.$f)+'</td>')};[void]$h.Append('</tr>')};[void]$h.Append('</tbody></table></body></html>');[IO.File]::WriteAllText($dialog.FileName,$h.ToString(),[Text.UTF8Encoding]::new($true))}
   2 {$csv=@(foreach($r in $records){$o=[ordered]@{};foreach($f in $fields){$v=[string]$r.$f;if($v -match '^[\s\x00-\x1f]*[=+@-]|^[\t\r\n]'){$v="'"+$v};$o[$f]=$v};[pscustomobject]$o});$csv|Export-Csv -LiteralPath $dialog.FileName -NoTypeInformation -Encoding UTF8}
   3 {[IO.File]::WriteAllText($dialog.FileName,(ConvertTo-Json -InputObject $report -Depth 10),[Text.UTF8Encoding]::new($true))}
  }
  [void][Windows.Forms.MessageBox]::Show('Assessment results exported. Review the file before sharing.','Export complete')
 }catch{[void][Windows.Forms.MessageBox]::Show('Unable to export assessment results. Check destination permissions and available space.','Export failed')}finally{$dialog.Dispose()}
}

$exportButton.Add_Click({ExportAssessmentResults})
function FinishAssessment {
$script:githubToken='';$script:blobCache=@{};$list=New-Object System.Collections.ArrayList;foreach($r in @($script:rows|Where-Object { $_.Source -ne 'Assessment Limitation' -and $_.Status -notin @('Unavailable','Failed','Rate limit exceeded','Skipped','Not supported','Partial') }|Sort-Object @{Expression={switch($_.Status){'Reported malicious match'{0};'Potential match'{1};'Risk indicator'{1};'Research lead'{2};default{3}}}})){$display=$r.PSObject.Copy();$display.Aliases=FormatAdvisoryAliases $r.Aliases;[void]$list.Add($display)};foreach($g in @($script:rows|Where-Object {$_.Source -eq 'Assessment Limitation' -or $_.Status -in @('Unavailable','Failed','Rate limit exceeded','Skipped','Not supported','Partial')}|Group-Object Source,Subject,Status,Context)){[void]$list.Add([pscustomobject]@{Source=$g.Group[0].Source;Subject=$g.Group[0].Subject;Status=$g.Group[0].Status;Detail=(($g.Group.Detail|Group-Object|ForEach-Object {"$($_.Name) (x$($_.Count))"}) -join '; ');Advisory='';Aliases='';Reference='';UTC=$g.Group[0].UTC;DetectionReason='';Context=$g.Group[0].Context;Evidence=$g.Group[0].Evidence})};$script:displayRows=@($list.ToArray());RefreshGrid;ShowSearches;ShowVirusTotal;$summary.Text=GetAssessmentSummary;$conclusion=if($script:progressState.Cancel){'Inconclusive - assessment interrupted; review partial results'}elseif(!$script:target){$(if(@($script:rows|Where-Object Status -eq 'Rate limit exceeded').Count){'Inconclusive - GitHub API rate limit exceeded'}else{'Inconclusive - target not verified'})}elseif(@($script:rows|Where-Object {$_.Status -eq 'Reported malicious match' -and $_.Context -ne 'Supplemental'}).Count){'Reported malicious software identified. Do not approve, download or install the affected version pending investigation. Review the advisory; if already used, coordinate with Security Operations to evaluate exposure.'}elseif(@($script:rows|Where-Object {$_.Status -in @('Potential match','Reported malicious match')}).Count){'Potential match - review'}elseif(@($script:rows|Where-Object Status -eq 'Risk indicator').Count){'Package characteristics require review - not proof of malware; check coverage'}elseif($script:target.Mode -eq 'Manual package' -and !@($script:rows|Where-Object {$_.Status -in @('Partial','Unavailable','Failed','Not supported','Rate limit exceeded','Skipped')}).Count){'No known malicious matches identified for the assessed package version'}else{'No known malware identified in completed checks - assessment limitations apply'};$summary.Text=$conclusion+"`r`n"+$summary.Text;$status.Text='Assessment ended. Review results and coverage. '+$script:budget;$tabs.SelectedTab=$b;$exportButton.Enabled=($script:rows.Count -gt 0)
}
function RestoreAssessmentUI {
 Write-AppDiagnostic 'ASSESSMENT' ('Worker ending | cancelled='+[bool]$script:progressState.Cancel+' | elapsedSeconds='+[math]::Round($script:watch.Elapsed.TotalSeconds,1));$timer.Stop();$script:watch.Stop();$progress.Visible=$false;$run.Text='Run Intelligence Assessment';$run.Enabled=$true;$test.Enabled=$true;$mode.Enabled=$true;$auth.Enabled=$true;$pat.Enabled=$auth.Checked;$manualMode=$mode.SelectedIndex -eq 1;$eco.Enabled=$manualMode;$pkg.Enabled=$manualMode;$ver.Enabled=$manualMode;$acq.Enabled=$manualMode;$sourceUrl.Enabled=$manualMode;$url.Enabled=!$manualMode;$ref.Enabled=!$manualMode;$form.UseWaitCursor=$false;$script:busy=$false
 if($script:worker){$script:worker.Dispose();$script:worker=$null};$script:workerHandle=$null;if($script:workerRunspace){$script:workerRunspace.Dispose();$script:workerRunspace=$null}
}
$form.Add_FormClosing({param($sender,$e) if($script:busy){$e.Cancel=$true;$script:progressState.Cancel=$true;$run.Enabled=$false;$run.Text='Cancelling...'}})
$timer.Add_Tick({
 if($script:watch.Elapsed.TotalMinutes -ge 5){$script:progressState.Cancel=$true;$run.Enabled=$false;$run.Text='Cancelling (time limit)...'}; $status.Text='Running - '+$script:progressState.Stage+' | '+$script:watch.Elapsed.ToString('hh\:mm\:ss')
 if($script:workerHandle -and $script:workerHandle.IsCompleted){
  $timer.Stop()
  try{$result=@($script:worker.EndInvoke($script:workerHandle))[-1];if(!$result -or !$result.PSObject.Properties['Rows']){throw 'Assessment worker returned no results'};$script:rows=$result.Rows;$script:deps=$result.Deps;$script:ranges=$result.Ranges;$script:target=$result.Target;$script:searches=$result.Searches;$script:budget=$result.Budget;if($script:progressState.Cancel){Gap 'Assessment' 'Skipped: cancelled or five-minute time limit reached; partial results only'};FinishAssessment}catch{Write-AppFault 'Assessment completion' $_;Gap 'Assessment' $_.Exception.Message 'Failed';$script:target=$null;FinishAssessment}finally{RestoreAssessmentUI}
 }
})
$run.Add_Click({
 if($script:busy){$script:progressState.Cancel=$true;$run.Enabled=$false;$run.Text='Cancelling...';return};if($mode.SelectedIndex -eq 1 -and $sourceUrl.Text.Trim() -and !(ValidSourceUrl $sourceUrl.Text.Trim())){[void][Windows.Forms.MessageBox]::Show('If provided, enter a valid HTTPS source URL without credentials, query or fragment.');return};ResetData;$exportButton.Enabled=$false;$script:busy=$true;$run.Enabled=$true;$test.Enabled=$false;$mode.Enabled=$false;$auth.Enabled=$false;$pat.Enabled=$false;$eco.Enabled=$false;$pkg.Enabled=$false;$ver.Enabled=$false;$acq.Enabled=$false;$sourceUrl.Enabled=$false;$url.Enabled=$false;$ref.Enabled=$false;$run.Text='Cancel Assessment';$progress.Visible=$true;$script:watch.Restart();$script:progressState.Stage='Preparing assessment';$script:progressState.Cancel=$false;$status.Text='Running Intelligence Assessment...';$grid.DataSource=$null;$script:resultSortColumn=$null;$script:resultSortDescending=$false;$script:displayRows=@();$summary.Text='Assessment running';Clear-MsiControls $research;$research.Height=0;$script:reviewChecks=@();Clear-MsiControls $vtPanel;$vtPanel.Visible=$false;$script:vtReviews=@()
 try{SetGitHubCredential;$script:worker=[PowerShell]::Create();$null=$script:worker.AddScript($workerCode);$rs=[runspacefactory]::CreateRunspace();$script:workerRunspace=$rs;$rs.Open();$script:worker.Runspace=$rs;foreach($entry in @{sharedProgress=$script:progressState;inputToken=$script:githubToken;manualInput=($mode.SelectedIndex -eq 1);inputKind=$acq.Text;inputSourceUrl=$sourceUrl.Text.Trim();inputEco=$eco.Text;inputName=$pkg.Text.Trim();inputVersion=$ver.Text.Trim();inputUrl=$url.Text.Trim();inputRef=$ref.Text.Trim()}.GetEnumerator()){$rs.SessionStateProxy.SetVariable($entry.Key,$entry.Value)};$script:githubToken='';$script:workerHandle=$script:worker.BeginInvoke();$timer.Start();Write-AppDiagnostic 'ASSESSMENT' 'Worker started'}catch{Write-AppFault 'Assessment startup' $_;$script:githubToken='';Gap 'Assessment' $_.Exception.Message 'Failed';try{FinishAssessment}finally{RestoreAssessmentUI}}
})
# Independent UI heartbeat; no network activity or assessment data.
$heartbeat=New-Object Windows.Forms.Timer;$heartbeat.Interval=60000
$heartbeat.Add_Tick({
 if($script:appClosing){return}
 try{$proc=[Diagnostics.Process]::GetCurrentProcess();try{Write-AppDiagnostic 'HEARTBEAT' ('workingSetMB='+[math]::Round($proc.WorkingSet64/1MB,1)+' | privateMB='+[math]::Round($proc.PrivateMemorySize64/1MB,1)+' | handles='+$proc.HandleCount+' | busy='+[bool]$script:busy+' | workerActive='+[bool]$script:workerHandle+' | assessmentTimer='+$timer.Enabled)}finally{$proc.Dispose()}}catch{Write-AppFault 'Heartbeat' $_}
})
$tabs.Add_SelectedIndexChanged({if(!$script:appClosing){Write-AppDiagnostic 'UI' ('Main tab index='+$tabs.SelectedIndex)}})
$form.Add_FormClosing({param($sender,$e) Write-AppDiagnostic 'CLOSING' ('reason='+$e.CloseReason+' | cancelled='+$e.Cancel)})
$form.Add_FormClosed({param($sender,$e) $script:appClosing=$true;Write-AppDiagnostic 'CLOSED' ([string]$e.CloseReason)})
try{
 Write-AppDiagnostic 'READY' 'Dialog starting';$heartbeat.Start()
 [void]$form.ShowDialog()
 Write-AppDiagnostic 'DIALOG_RETURN' 'Dialog returned'
}catch{
 Write-AppFault 'Main dialog' $_
 try{[void][Windows.Forms.MessageBox]::Show('Unexpected application error. Assessment results may be incomplete. Review the application diagnostic log.','ISO application error')}catch{}
 throw
}finally{
 $script:appClosing=$true
 foreach($t in @($heartbeat,$timer)){try{$t.Stop();$t.Dispose()}catch{Write-AppFault 'Timer disposal' $_}}
 $script:progressState.Cancel=$true;$script:githubToken=''
 if($script:worker){try{$script:worker.Dispose()}catch{Write-AppFault 'Worker disposal' $_};$script:worker=$null}
 $script:workerHandle=$null
 if($script:workerRunspace){try{$script:workerRunspace.Dispose()}catch{Write-AppFault 'Runspace disposal' $_};$script:workerRunspace=$null}
 try{$pat.Clear();$script:blobCache=@{};$script:reviewChecks=@();$script:vtReviews=@();$form.Dispose()}catch{Write-AppFault 'Form disposal' $_}
 Write-AppDiagnostic 'END' ('faultObserved='+$script:appFault)
}
