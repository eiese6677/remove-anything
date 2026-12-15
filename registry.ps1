# Read only. The application name is passed as data, never as script text.
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$app = $env:REMOVE_ANYTHING_QUERY
$pattern = '(?i)(?<![\p{L}\p{N}])' + [regex]::Escape($app) + '(?![\p{L}\p{N}])'
$installed = [Collections.ArrayList]::new()
$keys = [Collections.ArrayList]::new()
$errorsFound = [Collections.ArrayList]::new()
$views = @('Registry32')
if ([Environment]::Is64BitOperatingSystem) { $views += 'Registry64' }
foreach ($hive in 'CurrentUser','LocalMachine') {
  foreach ($view in $views) {
    $base = $null
    $scope = "$hive/$view"
    try {
      $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive,$view)
      $uninstall = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
      $parent = $base.OpenSubKey($uninstall)
      if ($parent) {
        try {
          foreach ($name in $parent.GetSubKeyNames()) {
            $entry = $null
            try {
              $entry = $parent.OpenSubKey($name)
              if (!$entry) { throw 'Unavailable' }
              $display = [string]$entry.GetValue('DisplayName')
              if ($display -match $pattern) {
                [void]$installed.Add(@{displayName=$display; publisher=[string]$entry.GetValue('Publisher'); path=$entry.Name; view=$view})
              }
            } catch { [void]$errorsFound.Add("$scope/Uninstall/$name") }
            finally { if ($entry) { $entry.Dispose() } }
          }
        } finally { $parent.Dispose() }
      }
    } catch { [void]$errorsFound.Add("$scope/Uninstall") }
    try {
      $software = $base.OpenSubKey('SOFTWARE')
      foreach ($vendor in $software.GetSubKeyNames()) {
        if ($vendor -eq $app) {
          [void]$keys.Add(@{path="$($software.Name)\$vendor";view=$view})
        }
        $key = $null
        try {
          $key = $software.OpenSubKey($vendor)
          if ($key) {
            foreach ($child in $key.GetSubKeyNames()) {
              if ($child -eq $app) { [void]$keys.Add(@{path="$($key.Name)\$child";view=$view}) }
            }
          }
        } catch { [void]$errorsFound.Add("$scope/Software/$vendor") }
        finally { if ($key) { $key.Dispose() } }
      }
    } catch { [void]$errorsFound.Add("$scope/Software") }
    finally {
      if ($software) { $software.Dispose(); $software = $null }
      if ($base) { $base.Dispose() }
    }
  }
}
@{registrations=$installed;keys=$keys;errors=$errorsFound} | ConvertTo-Json -Depth 5 -Compress
