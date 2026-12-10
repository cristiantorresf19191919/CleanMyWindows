$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$request=[Console]::In.ReadToEnd()|ConvertFrom-Json
$items=$request.paths
$results=@();$budget=512MB
foreach($requested in $items|Select-Object -First 12){
    $r=@{path=[string]$requested;signature='unavailable';publisher='';sha256='';error=''}
    try {
        $f=Get-Item -LiteralPath $requested -ErrorAction Stop
        if($f.PSIsContainer -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)) {throw 'Not an ordinary executable file.'}
        $beforeLength=$f.Length;$beforeWrite=$f.LastWriteTimeUtc.Ticks
        if($beforeLength -gt 128MB -or $beforeLength -gt $budget){$r.error='File provenance skipped: per-file or session read budget reached.';$results+=$r;continue}
        $budget-=$beforeLength
        $s=Get-AuthenticodeSignature -LiteralPath $requested -ErrorAction Stop
        $r.signature=[string]$s.Status
        if($s.SignerCertificate){$r.publisher=[string]$s.SignerCertificate.Subject}
        $r.sha256=[string](Get-FileHash -LiteralPath $requested -Algorithm SHA256 -ErrorAction Stop).Hash
        $after=Get-Item -LiteralPath $requested -ErrorAction Stop
        if($after.Length -ne $beforeLength -or $after.LastWriteTimeUtc.Ticks -ne $beforeWrite){$r.signature='changed';$r.sha256='';$r.error='File changed during inspection; identity is not established.'}
    }catch{$r.signature='unavailable';$r.sha256='';$r.publisher='';$r.error=('File provenance could not be read: '+$_.FullyQualifiedErrorId)}
    $results+=$r
}
ConvertTo-Json -InputObject @($results) -Depth 4 -Compress
