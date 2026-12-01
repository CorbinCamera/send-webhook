param([Parameter(Mandatory)][string]$Request)

$ErrorActionPreference = 'Stop'
$store = Join-Path $env:LOCALAPPDATA 'send-webhook\aliases'

function Get-AliasFile([string]$name) {
    $hash = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($name.ToUpperInvariant())
        $key = [BitConverter]::ToString($hash.ComputeHash($bytes)).Replace('-', '')
        Join-Path $store "$key.json"
    } finally { $hash.Dispose() }
}

function Protect-Value([string]$value) {
    $bytes = [Text.Encoding]::UTF8.GetBytes($value)
    $ciphertext = [Security.Cryptography.ProtectedData]::Protect($bytes, $null, 'CurrentUser')
    [Convert]::ToBase64String($ciphertext)
}

function Read-Value([string]$encrypted) {
    $ciphertext = [Convert]::FromBase64String($encrypted)
    $bytes = [Security.Cryptography.ProtectedData]::Unprotect($ciphertext, $null, 'CurrentUser')
    [Text.Encoding]::UTF8.GetString($bytes)
}

function Save-Endpoint($path, $name, $url, $secret) {
    $uri = $null
    if ($url -isnot [string] -or ![Uri]::TryCreate($url, 'Absolute', [ref]$uri) -or
        $uri.Scheme -notin 'https', 'http' -or !$uri.Host -or $uri.Fragment) {
        return @{status='invalid_url'}
    }
    if ($null -ne $secret -and ($secret -isnot [string] -or [string]::IsNullOrWhiteSpace($secret) -or
        $uri.Scheme -ne 'https' -or $uri.DnsSafeHost -ne 'oapi.dingtalk.com')) {
        return @{status='invalid_signing_configuration'}
    }
    [void][IO.Directory]::CreateDirectory($store)
    if (![IO.File]::Exists($path)) {
        $temp = Join-Path $store ([Guid]::NewGuid().ToString() + '.tmp')
        try {
            $record = @{alias=$name; endpoint=(Protect-Value $url)}
            if ($secret) { $record.secret = Protect-Value $secret }
            [IO.File]::WriteAllText($temp, ($record | ConvertTo-Json -Compress))
            # Publish the complete record without replacing a concurrent registration.
            try { [IO.File]::Move($temp, $path) }
            catch [IO.IOException] { if (![IO.File]::Exists($path)) { throw } }
        } finally {
            [IO.File]::Delete($temp)
        }
    }
    $stored = [IO.File]::ReadAllText($path) | ConvertFrom-Json
    if ((Read-Value $stored.endpoint) -cne $url) { return @{status='alias_conflict'} }
    if ($secret -and (!$stored.secret -or (Read-Value $stored.secret) -cne $secret)) {
        return @{status='signing_secret_conflict'}
    }
    return @{status='saved'; alias=$stored.alias}
}

function Get-DeliveryUri($record) {
    $uri = [uri](Read-Value $record.endpoint)
    if (!$record.secret) { return $uri }
    if ($uri.Scheme -ne 'https' -or $uri.DnsSafeHost -ne 'oapi.dingtalk.com') { throw 'Invalid signing target' }
    $secret = Read-Value $record.secret
    $timestamp = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $hmac = [Security.Cryptography.HMACSHA256]::new([Text.Encoding]::UTF8.GetBytes($secret))
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes("$timestamp`n$secret")
        $signature = [Convert]::ToBase64String($hmac.ComputeHash($bytes))
    } finally { $hmac.Dispose() }
    $builder = [UriBuilder]::new($uri)
    $params = [Web.HttpUtility]::ParseQueryString($uri.Query)
    $params['timestamp'] = [string]$timestamp
    $params['sign'] = $signature
    $builder.Query = $params.ToString()
    $builder.Uri
}

function Send-Message([uri]$uri, $inputData) {
    $hasText = $null -ne $inputData.PSObject.Properties['text']
    $hasBody = $null -ne $inputData.PSObject.Properties['payload']
    if ($hasText -eq $hasBody) { return @{status='provide_text_or_payload'} }
    $domain = $uri.DnsSafeHost
    $feishu = $domain -in 'open.feishu.cn', 'open.larksuite.com'
    $chatRobot = $domain -in 'qyapi.weixin.qq.com', 'oapi.dingtalk.com'
    if ($hasBody) {
        $body = $inputData.payload
        if ($body -isnot [pscustomobject]) { return @{status='invalid_payload'} }
    } else {
        $message = $inputData.text
        if ($message -isnot [string] -or [string]::IsNullOrWhiteSpace($message)) {
            return @{status='empty_message'}
        }
        if ($feishu) { $body = @{msg_type='text'; content=@{text=$message}} }
        elseif ($chatRobot) { $body = @{msgtype='text'; text=@{content=$message}} }
        elseif ($domain -in 'discord.com', 'discordapp.com') { $body = @{content=$message} }
        else { $body = @{text=$message} }
    }
    Add-Type -AssemblyName System.Net.Http
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect = $false
    $client = [Net.Http.HttpClient]::new($handler)
    $client.Timeout = [TimeSpan]::FromSeconds(15)
    $json = ConvertTo-Json -InputObject $body -Compress -Depth 100
    $content = [Net.Http.StringContent]::new($json, [Text.Encoding]::UTF8, 'application/json')
    $response = $null
    try {
        $response = $client.PostAsync($uri, $content).GetAwaiter().GetResult()
        $http = [int]$response.StatusCode
        if (!$response.IsSuccessStatusCode) { return @{status='http_error'; http=$http} }
        if ($feishu -or $chatRobot) {
            $reply = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json
            $code = if ($chatRobot) { $reply.errcode } elseif ($null -ne $reply.code) { $reply.code } else { $reply.StatusCode }
            if ("$code" -notmatch '^-?\d+$') { return @{status='delivery_unknown'; http=$http} }
            if ("$code" -ne '0') { return @{status='provider_error'; code=$code; http=$http} }
        }
        return @{status='accepted'; http=$http}
    } catch { return @{status='delivery_unknown'} }
    finally {
        if ($response) { $response.Dispose() }
        $content.Dispose()
        $client.Dispose()
    }
}

function Invoke-Request($data) {
    if ($data.action -eq 'list') {
        $names = @(if ([IO.Directory]::Exists($store)) {
            foreach ($file in [IO.Directory]::GetFiles($store, '*.json')) {
                ([IO.File]::ReadAllText($file) | ConvertFrom-Json).alias
            }
        })
        return @{status='listed'; aliases=@($names | Sort-Object)}
    }
    if ($data.action -notin 'save', 'send') { return @{status='invalid_action'} }
    if ($data.alias -isnot [string] -or [string]::IsNullOrWhiteSpace($data.alias)) {
        return @{status='invalid_alias'}
    }
    $name = $data.alias.Trim().Normalize()
    $path = Get-AliasFile $name
    if ($data.action -eq 'save') { return Save-Endpoint $path $name $data.url $data.secret }
    if (![IO.File]::Exists($path)) { return @{status='unknown_alias'} }
    $record = [IO.File]::ReadAllText($path) | ConvertFrom-Json
    return Send-Message (Get-DeliveryUri $record) $data
}

try {
    $data = ConvertFrom-Json -InputObject $Request
} catch {
    '{"status":"invalid_json"}'
    exit 1
}
try {
    if ($PSVersionTable.PSEdition -eq 'Desktop') { Add-Type -AssemblyName System.Security }
    $result = Invoke-Request $data
}
catch { $result = @{status='local_error'} }
$result | ConvertTo-Json -Compress
if ($result.status -notin 'saved', 'listed', 'accepted') { exit 1 }
exit 0
