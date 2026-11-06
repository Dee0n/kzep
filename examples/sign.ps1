# Подписать файлы через окно kzep и сохранить рядом подписи .cms, затем проверить первую.
# Пример: .\sign.ps1 -Kzep C:\kzep\kzep.exe -Files C:\Temp\contract.pdf -Bin 123456789012
param(
    [Parameter(Mandatory)] [string] $Kzep,
    [Parameter(Mandatory)] [string[]] $Files,
    [string] $Title = 'Подписание документов',
    [string] $Bin = ''
)
$ErrorActionPreference = 'Stop'
$work = Join-Path $env:TEMP ('kzep_' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $work | Out-Null
try {
    $request = @{ files = @($Files | ForEach-Object { (Resolve-Path $_).Path }); title = $Title; bin = $Bin }
    $utf8 = New-Object Text.UTF8Encoding $false
    [IO.File]::WriteAllText("$work\request.json", ($request | ConvertTo-Json), $utf8)

    # kzep.exe собран как оконное приложение, ждём его через Start-Process -Wait
    Start-Process $Kzep -ArgumentList 'sign-ui', "`"$work\request.json`"", "`"$work\result.json`"" -Wait
    $result = [IO.File]::ReadAllText("$work\result.json", $utf8) | ConvertFrom-Json
    if ($result.cancel) { 'Отменено'; return }
    if (-not $result.ok) { throw "Подпись не создана: $($result.error)" }
    if ($result.tsaError) { "Подписано без метки времени: $($result.tsaError)" }

    for ($i = 0; $i -lt $Files.Count; $i++) {
        $cms = (Resolve-Path $Files[$i]).Path + '.cms'
        [IO.File]::WriteAllBytes($cms, [Convert]::FromBase64String($result.signatures[$i]))
        "Подпись: $cms"
    }

    $first = (Resolve-Path $Files[0]).Path
    Start-Process $Kzep -ArgumentList 'verify-cms', "`"$first`"", "`"$first.cms`"", "`"$work\verify.json`"" -Wait
    $v = [IO.File]::ReadAllText("$work\verify.json", $utf8) | ConvertFrom-Json
    'Проверка: подпись {0}, OCSP {1}, подписал {2}' -f $v.mathOk, $v.ocspOk, $v.cert.subjectCN
}
finally {
    Remove-Item -Recurse -Force $work
}
