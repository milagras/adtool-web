#Requires -Modules GroupPolicy, NetSecurity
<#
  Создаёт GPO с правилом брандмауэра Windows:
  разрешить ВСЁ входящее с сервера ADTool (-SourceIP)
  и привязывает GPO к домену (или к указанным OU).

  Запуск: на DC или ПК с RSAT (Управление групповой политикой), от Domain Admin.
  То же самое делает кнопка в ADTool: Настройки → Брандмауэр на ПК.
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
    [switch]$NoLink,           # только создать GPO, не привязывать
    [string]$Domain   = '',    # DNS-имя домена; пусто = домен этого компьютера
    [string]$Server   = ''     # контроллер для всех операций; пусто = выбор Windows
)

$ErrorActionPreference = 'Stop'
if (-not $GpoName) { $GpoName = "ADTool - Firewall allow from $SourceIP" }

if (-not $Domain) { $Domain = $env:USERDNSDOMAIN }
if (-not $Domain) { $Domain = (Get-WmiObject Win32_ComputerSystem).Domain }
if (-not $Domain) { throw 'Не удалось определить домен. Укажите -Domain.' }
$Domain   = $Domain.ToLower()
$domainDN = ($Domain.Split('.') | ForEach-Object { "DC=$_" }) -join ','
if (-not $Target) { $Target = @($domainDN) }

$srv = @{}
if ($Server) { $srv['Server'] = $Server }

Write-Output "Домен:    $Domain"
Write-Output "GPO:      $GpoName"
Write-Output "Источник: $SourceIP"
if ($Server) { Write-Output "DC:       $Server" }

# 1. GPO
$gpo = Get-GPO -Name $GpoName -Domain $Domain @srv -ErrorAction SilentlyContinue
if (-not $gpo) {
    $gpo = New-GPO -Name $GpoName -Domain $Domain @srv -Comment "Брандмауэр: разрешить всё входящее с сервера ADTool ($SourceIP). Нужно для опроса ПК (SMB, WMI, ping)."
    Write-Output "[+] Создана GPO: $($gpo.DisplayName)"
} else {
    Write-Output "[=] GPO уже есть, обновляю правило"
}

# 2. Правило брандмауэра внутри GPO
$ng = @{ PolicyStore = "$Domain\$GpoName" }
if ($Server) { $ng['DomainController'] = $Server }
$session = Open-NetGPO @ng
Remove-NetFirewallRule -GPOSession $session -DisplayName 'ADTool*' -ErrorAction SilentlyContinue
New-NetFirewallRule -GPOSession $session `
    -DisplayName "ADTool: всё с $SourceIP" `
    -Description 'Сервер ADTool: опрос ПК (кто в системе, MAC, WMI), ping, RDP' `
    -Direction Inbound -Action Allow -Profile Any -Protocol Any `
    -RemoteAddress $SourceIP | Out-Null
Save-NetGPO -GPOSession $session
Write-Output "[+] Правило записано: ADTool: всё с $SourceIP"

# 3. Привязка
if (-not $NoLink) {
    foreach ($t in $Target) {
        $linked = (Get-GPInheritance -Target $t -Domain $Domain @srv).GpoLinks | Where-Object { $_.GpoId -eq $gpo.Id }
        if ($linked) {
            Write-Output "[=] Уже привязана: $t"
        } else {
            New-GPLink -Guid $gpo.Id -Target $t -LinkEnabled Yes -Domain $Domain @srv | Out-Null
            Write-Output "[+] Привязана к: $t"
        }
    }
}

Write-Output ''
Write-Output 'Готово. На ПК применится за ~90 минут или сразу после: gpupdate /force'
Write-Output "Проверка на ПК: Get-NetFirewallRule -PolicyStore RSOP -DisplayName 'ADTool*'"
