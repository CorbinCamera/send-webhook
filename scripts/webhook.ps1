param([Parameter(Mandatory)][string]$Request)

# Compatibility entry point for agents that already call webhook.ps1.
$OutputEncoding = [Text.UTF8Encoding]::new($false)
$scriptPath = Join-Path $PSScriptRoot 'webhook.py'
if (Get-Command py -CommandType Application -ErrorAction SilentlyContinue) {
    $Request | py -3 $scriptPath
} else {
    $Request | python $scriptPath
}
exit $LASTEXITCODE
