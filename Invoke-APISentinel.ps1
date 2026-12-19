param([string]$ConfigPath = ".\configs\endpoints.json", [switch]$Json)
$argsList = @(".\src\sentinel.py", $ConfigPath)
if ($Json) { $argsList += "--json" }
& .\.venv\Scripts\python.exe @argsList
exit $LASTEXITCODE
