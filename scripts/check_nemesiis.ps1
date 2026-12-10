# CVE-2026-142748 (NemesIIS): read-only patch check, run on the Windows server.
# Compares System.Web.dll with the fixed builds and checks for a restart since the file changed.
$boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
$iis  = [bool](Get-Service W3SVC -ErrorAction SilentlyContinue)

$files = Get-Item "$env:windir\Microsoft.NET\Framework*\v*\System.Web.dll" -ErrorAction SilentlyContinue
foreach ($f in $files) {
    $i = $f.VersionInfo
    $v = [version]::new($i.FileMajorPart, $i.FileMinorPart, $i.FileBuildPart, $i.FilePrivatePart)
    if ($v.Major -eq 2) {
        $state = if ($v.Revision -lt 8990) { 'VULNERABLE' } else { 'CHECK (3.5: compare with MSRC)' }
    } else {
        $fixed = if ($v.Minor -lt 8) { [version]'4.7.4152.0' }
                 elseif ($v.Build -ge 9000) { [version]'4.8.9366.0' }
                 else { [version]'4.8.4813.0' }
        $state = if ($v -ge $fixed) { 'patched' } else { 'VULNERABLE' }
    }
    if ($state -eq 'patched' -and $f.LastWriteTime -gt $boot) { $state = 'RESTART PENDING' }
    [pscustomobject]@{
        Computer = $env:COMPUTERNAME; IIS = $iis; File = $f.FullName
        Version = "$v"; LastBoot = $boot; State = $state
    }
}
