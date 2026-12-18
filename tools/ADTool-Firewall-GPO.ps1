#Requires -Modules GroupPolicy, NetSecurity
<#
  Создаёт GPO с правилом брандмауэра Windows:
  разрешить ВСЁ входящее с сервера ADTool (-SourceIP)
  и привязывает GPO к домену (или к указанным OU).

  Запуск: на DC или ПК с RSAT (Управление групповой политикой), от Domain Admin.
  Повторный запуск безопасен: правило пересоздаётся, ссылка не дублируется.

  Примеры:
    .\ADTool-Firewall-GPO.ps1 -SourceIP 10.0.0.24
    .\ADTool-Firewall-GPO.ps1 -SourceIP 10.0.0.24 -Target 'OU=Workstations,DC=example,DC=local'
    .\ADTool-Firewall-GPO.ps1 -SourceIP 10.0.0.24 -NoLink
#>
param(
    [Parameter(Mandatory = $true)][string]$SourceIP,   # IP сервера ADTool
    [string]$GpoName  = '',
    [string[]]$Target = @(),   # DN OU для привязки; пусто = корень домена
    [switch]$NoLink            # только создать GPO, не привязывать
)

$ErrorActionPreference = 'Stop'
if (-not $GpoName) { $GpoName = "ADTool - Firewall allow from $SourceIP" }

$domain = $env:USERDNSDOMAIN.ToLower()
if (-not $domain) { throw 'Не удалось определить домен. Запустите под доменной учёткой.' }
$domainDN = ($domain.Split('.') | ForEach-Object { "DC=$_" }) -join ','
if (-not $Target) { $Target = @($domainDN) }

Write-Host "Домен:   $domain"
Write-Host "GPO:     $GpoName"
Write-Host "Источник: $SourceIP"

# 1. GPO
$gpo = Get-GPO -Name $GpoName -ErrorAction SilentlyContinue
if (-not $gpo) {
    $gpo = New-GPO -Name $GpoName -Comment "Брандмауэр: разрешить всё входящее с сервера ADTool ($SourceIP). Нужно для опроса ПК (SMB, WMI, ping)."
    Write-Host "Создана GPO: $($gpo.DisplayName)" -ForegroundColor Green
} else {
    Write-Host "GPO уже есть, обновляю правило" -ForegroundColor Yellow
}

# 2. Правило брандмауэра внутри GPO
$session = Open-NetGPO -PolicyStore "$domain\$GpoName"
Remove-NetFirewallRule -GPOSession $session -DisplayName 'ADTool*' -ErrorAction SilentlyContinue
New-NetFirewallRule -GPOSession $session `
    -DisplayName "ADTool: всё с $SourceIP" `
    -Description 'Сервер ADTool: опрос ПК (кто в системе, MAC, WMI), ping, RDP' `
    -Direction Inbound -Action Allow -Profile Any -Protocol Any `
    -RemoteAddress $SourceIP | Out-Null
Save-NetGPO -GPOSession $session
Write-Host "Правило записано: ADTool: всё с $SourceIP" -ForegroundColor Green

# 3. Привязка
if (-not $NoLink) {
    foreach ($t in $Target) {
        $linked = (Get-GPInheritance -Target $t).GpoLinks | Where-Object { $_.GpoId -eq $gpo.Id }
        if ($linked) {
            Write-Host "Уже привязана: $t" -ForegroundColor Yellow
        } else {
            New-GPLink -Guid $gpo.Id -Target $t -LinkEnabled Yes | Out-Null
            Write-Host "Привязана к: $t" -ForegroundColor Green
        }
    }
}

Write-Host ''
Write-Host 'Готово. На ПК применится за ~90 минут или сразу после: gpupdate /force' -ForegroundColor Cyan
Write-Host "Проверка на ПК: Get-NetFirewallRule -PolicyStore RSOP -DisplayName 'ADTool*'" -ForegroundColor Cyan
