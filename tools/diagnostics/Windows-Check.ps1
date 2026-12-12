# iProxy / Windows PowerShell 5.1. Runs inside a child scope even when pasted.
& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    function Get-DesktopFiles {
        $roots = @("$env:LOCALAPPDATA\Codex\Logs", "$env:LOCALAPPDATA\ChatGPT\Logs")
        $packages = Get-ChildItem -LiteralPath "$env:LOCALAPPDATA\Packages" -Directory -Filter 'OpenAI.*' -ErrorAction SilentlyContinue
        foreach ($pkg in $packages) {
            if ($pkg.Name -match '^OpenAI\.(Codex|ChatGPT)_') {
                $roots += $pkg.FullName + '\LocalCache\Local\Codex\Logs'
                $roots += $pkg.FullName + '\LocalCache\Local\ChatGPT\Logs'
            }
        }
        foreach ($root in $roots) {
            if (Test-Path -LiteralPath $root -PathType Container) {
                Get-ChildItem -LiteralPath $root -Recurse -File -Filter '*.log' -ErrorAction SilentlyContinue |
                    Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 10
            }
        }
    }
    function Get-LogMark {
        $files = @{}
        foreach ($f in (Get-DesktopFiles)) {
            $files[$f.FullName] = @($f.Length, $f.CreationTimeUtc.Ticks)
        }
        return $files
    }
    function Show-LogChange($before, $since) {
        # Only fixed route classes, documented network error symbols and numeric status.
        $routes = [ordered]@{
            '用量'='/wham/usage\b|usage[_ -]settings|rate[_ -]?limits?\b'
            '工作空间'='workspace[_ -]?(settings|routing)|/accounts/(optimized/)?check\b'
            '用户设置'='/settings/user\b|user[_ -]settings'
            '语音'='/voice\b|voice[_ -]settings'
            '流式连接'='websocket|\bwss://|stream disconnected'
        }
        $rx = '(?i)\b(?:ERR_(?:NAME_NOT_RESOLVED|DNS_TIMED_OUT|CONNECTION_RESET|TIMED_OUT|CONNECTION_TIMED_OUT|CONNECTION_CLOSED|PROXY_CONNECTION_FAILED|TUNNEL_CONNECTION_FAILED|NETWORK_CHANGED|CERT_AUTHORITY_INVALID|CERT_COMMON_NAME_INVALID|SSL_PROTOCOL_ERROR|HTTP2_PROTOCOL_ERROR|QUIC_PROTOCOL_ERROR|INTERNET_DISCONNECTED|FAILED)|cloudflare_challenge|ENOTFOUND|EAI_AGAIN|ETIMEDOUT|ECONNRESET|ECONNREFUSED|CERT_HAS_EXPIRED|workspace routing discovery failed|workspace routing is unavailable|TLS handshake|certificate verify failed|DNS lookup failed|sa_server_request_failed|error_is_connect=true)\b'
        $code = '(?i)\b(?:accountsHttpStatus|httpStatus|status(?:Code)?|HTTP(?:/[0-9.]+)?)["\s:=]+(0|[1-5][0-9]{2})\b'
        $seen = @{}
        $newLines = 0
        $failed = 0
        $limited = 0
        $files = @(Get-DesktopFiles)
        foreach ($f in $files) {
            $start = 0L
            if ($before.ContainsKey($f.FullName) -and ($before[$f.FullName][1] -eq $f.CreationTimeUtc.Ticks)) {
                if ($f.Length -eq $before[$f.FullName][0]) { continue }
                if ($f.Length -gt $before[$f.FullName][0]) { $start = $before[$f.FullName][0] }
            } elseif ($f.CreationTimeUtc -lt $since.AddSeconds(-1)) { continue }
            $fs = $null
            $sr = $null
            try {
                $fs = [IO.File]::Open($f.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
                if (($fs.Length - $start) -gt 1048576) { $start = $fs.Length - 1048576; $limited++ }
                [void]$fs.Seek($start, [IO.SeekOrigin]::Begin)
                $sr = [IO.StreamReader]::new($fs, [Text.Encoding]::UTF8, $true)
                $count = 0
                while (($count -lt 4096) -and ($null -ne ($line = $sr.ReadLine()))) {
                    $count++
                    $newLines++
                    $parts = @()
                    foreach ($item in $routes.GetEnumerator()) {
                        if ($line -match $item.Value) { $parts += $item.Key }
                    }
                    if ($line -match $code) { $parts += ('status=' + $Matches[1]) }
                    foreach ($hit in [regex]::Matches($line, $rx)) {
                        $parts += $hit.Value.ToLowerInvariant()
                        if ($parts.Count -ge 9) { break }
                    }
                    if ($parts.Count -gt 0) {
                        $tag = ($parts -join ' | ')
                        $seen[$tag] = 1 + [int]$seen[$tag]
                    }
                }
                if ($count -ge 4096) { $limited++ }
            } catch { $failed++ } finally {
                if ($null -ne $sr) { $sr.Dispose() }
                if ($null -ne $fs) { $fs.Dispose() }
            }
        }
        Write-Output ("日志文件 {0}，新增行 {1}，读取失败 {2}，截取上限触发 {3}" -f $files.Count,$newLines,$failed,$limited)
        if ($seen.Count -eq 0) { Write-Output '没有提取到类别或状态码，无法判断请求是否成功。' }
        $seen.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 20 | ForEach-Object {
            Write-Output ("  {0} 次  {1}" -f $_.Value,$_.Key)
        }
    }
    function Get-DesktopSockets {
        $apps = @(Get-Process -Name 'Codex','ChatGPT' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id)
        if ($apps.Count -eq 0) { return }
        Get-NetTCPConnection -RemotePort 443 -OwningProcess $apps -ErrorAction SilentlyContinue |
            Where-Object { $_.State -eq 'Established' }
    }
    function Measure-DesktopStep($label, $action) {
        Write-Host ("[{0}] {1}" -f $label,$action) -ForegroundColor Cyan
        [void](Read-Host '准备好后在这里按回车。看到开始提示后，切到桌面应用操作')
        if (-not (Get-Process -Name 'Codex','ChatGPT' -ErrorAction SilentlyContinue)) {
            Write-Output '未观察到已知的桌面进程名称，连接采样可能为空。'
        }
        $old = @{}
        $during = @{}
        $indexes = @{}
        $fail = 0
        try {
            foreach ($c in (Get-DesktopSockets)) { $old[($c.OwningProcess,$c.LocalAddress,$c.LocalPort,$c.RemoteAddress -join '|')] = $true }
        } catch { $fail++ }
        $before = Get-LogMark
        $since = [DateTime]::UtcNow
        Write-Host '开始，请在应用中操作。约 15 秒后自动汇总。' -ForegroundColor Green
        $clock = [Diagnostics.Stopwatch]::StartNew()
        do {
            try {
                foreach ($c in (Get-DesktopSockets)) {
                    $key = ($c.OwningProcess,$c.LocalAddress,$c.LocalPort,$c.RemoteAddress -join '|')
                    if ($c.State -eq 'Established') { $during[$key] = $true }
                    if ($localMap.ContainsKey($c.LocalAddress)) { $indexes[$localMap[$c.LocalAddress]] = $true }
                }
            } catch { $fail++ }
            Start-Sleep -Milliseconds 800
        } while ($clock.Elapsed.TotalSeconds -lt 15)
        $retained = @($during.Keys | Where-Object { $old.ContainsKey($_) }).Count
        $nowNew = $during.Count - $retained
        Write-Output ("[{0}] UTC {1} 至 {2}" -f $label,$since.ToString('HH:mm:ss'),[DateTime]::UtcNow.ToString('HH:mm:ss'))
        Write-Output ("桌面进程 TCP 443 采样，沿用相同端点组合 {0}，另见 {1}，接口索引 [{2}]，采样异常 {3}" -f $retained,$nowNew,($indexes.Keys -join ','),$fail)
        Show-LogChange $before $since
    }
    function Show-Route($label,$addr) {
        try {
            $best = Find-NetRoute -RemoteIPAddress $addr -ErrorAction Stop |
                Where-Object { $null -ne $_.NextHop } | Select-Object -First 1
            if ($null -eq $best) { throw 'missing route' }
            $kind = '其他'
            if ($best.NextHop -eq '192.168.0.2') { $kind = '旁路由 .2' }
            if ($best.NextHop -eq '192.168.0.1') { $kind = '主路由 .1' }
            if ($best.NextHop -in @('0.0.0.0','::')) { $kind = '链路直达' }
            Write-Output ("  {0}  接口索引 {1}  下一跳 {2}" -f $label,[int]$best.InterfaceIndex,$kind)
        } catch { Write-Output ("  {0}  无法确定选路" -f $label) }
    }
    function Get-AddressLabel($addr) {
        if ($addr -in @('157.240.1.33','199.96.59.95')) { return ('与主路由异常样本一致 ' + $addr) }
        if ($addr -match '^(104\.(1[6-9]|2[0-7])\.|172\.(6[4-9]|7[01])\.)') { return $addr }
        return '其他地址（隐藏）'
    }
    $localMap = @{}
    $probeStart = [DateTime]::UtcNow
    Write-Output ('开始时间 UTC ' + $probeStart.ToString('yyyy-MM-dd HH:mm:ss'))
    Get-NetIPAddress -ErrorAction SilentlyContinue | ForEach-Object { $localMap[$_.IPAddress] = [int]$_.InterfaceIndex }
    Write-Output 'iProxy 桌面复测 1.0 | 不修改网络、代理或账号设置。不读取会话文件。'
    Write-Output '只输出新日志中的类别与状态。TCP 端点统计覆盖桌面应用全部连接，不能识别 WebSocket 或具体请求。'
    Write-Output '最后按系统设置解析三个域名，并复核网卡已配置的 Google DNS。不请求任何账户接口。'
    Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | ForEach-Object {
        $label = '其他'
        if ($_.InterfaceAlias -eq 'Radmin VPN') { $label = 'Radmin VPN' }
        if ($_.InterfaceAlias -in @('以太网','Ethernet')) { $label = '以太网' }
        Write-Output ("默认路由  接口索引 {0} ({1})  路由跃点 {2}  接口跃点 {3}" -f $_.InterfaceIndex,$label,$_.RouteMetric,$_.InterfaceMetric)
    }
    Measure-DesktopStep 'A 旧会话' '在能用的旧会话发一条简短消息，确认能否收到新回复。'
    Measure-DesktopStep 'B 计费页' '在「使用情况和计费」点击一次重试。'
    Measure-DesktopStep 'C 新会话' '在新聊天的工作空间设置提示处点击一次重试。'
    Write-Output '[D 系统解析与选路] 仅显示样本范围中的公开 IPv4。网卡配置与最终上游可能不同。'
    $configured = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        ForEach-Object { $_.ServerAddresses } | Where-Object { $_ -in @('8.8.8.8','8.8.4.4') } | Sort-Object -Unique)
    foreach ($server in $configured) { Show-Route $server $server }
    foreach ($domain in @('chatgpt.com','auth.openai.com','ws.chatgpt.com')) {
        Write-Output $domain
        try {
            $task = [System.Net.Dns]::GetHostAddressesAsync($domain)
            if (-not $task.Wait(5000)) { throw 'timeout' }
            $list = @($task.Result | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | Select-Object -First 4)
            if ($list.Count -eq 0) { Write-Output '  系统没有返回 IPv4 地址' }
            foreach ($a in $list) {
                $v4 = $a.IPAddressToString
                Show-Route ('系统  ' + (Get-AddressLabel $v4)) $v4
            }
        } catch { Write-Output '  系统解析失败或超时' }
        foreach ($server in $configured) {
            try {
                $ans = @(Resolve-DnsName -Name $domain -Type A -Server $server -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop |
                    Where-Object { $_.Type -eq 'A' } | ForEach-Object { Get-AddressLabel $_.IPAddress })
                if ($ans.Count -eq 0) { $ans = @('无 A 记录') }
                Write-Output ("  指定 {0}  {1}" -f $server,($ans -join ', '))
            } catch { Write-Output ("  指定 {0}  查询失败或超时" -f $server) }
        }
    }
    Write-Output '结束。只需核对和分享 A/B/C/D 的汇总，无需上传日志文件。'
}
