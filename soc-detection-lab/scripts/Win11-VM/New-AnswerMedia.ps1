# Prepare disposable Windows Setup media. The checked-in XML remains a placeholder.
# Deliberate lab exception: the template bypasses only TPM. VM firmware uses Secure Boot.
$ErrorActionPreference='Stop'
$dir='C:\Lab\VMs\Win11'
$iso=Join-Path $dir 'answer.iso'
if(Test-Path -LiteralPath $iso){throw 'Answer ISO already exists.'}
# Use a unique private staging directory. Only a reversible Windows Setup value is staged.
$temp=New-Item -ItemType Directory -Path (Join-Path $dir ([guid]::NewGuid().ToString()))
$part=Join-Path $temp.FullName 'answer.partial'
try {
 $acl=Get-Acl $temp.FullName
 $acl.SetAccessRuleProtection($true,$false)
 $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
 $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
 Set-Acl $temp.FullName $acl
 $src=New-Item -ItemType Directory -Path (Join-Path $temp.FullName 'content')
 [xml]$xml=Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'autounattend.xml')
 $pw=Read-Host 'Local password for Win11-Victim\winadmin' -AsSecureString
 $ptr=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($pw)
 try {
  # Setup expects UTF-16LE(password + Password) for LocalAccount with PlainText=false.
  $raw=[Text.Encoding]::Unicode.GetBytes(([Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)+'Password'))
  $xml.SelectSingleNode("//*[local-name()='Password']/*[local-name()='Value']").InnerText=[Convert]::ToBase64String($raw)
 } finally { if($raw){[Array]::Clear($raw,0,$raw.Length)};[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr);$pw.Dispose() }
 $xml.Save((Join-Path $src.FullName 'autounattend.xml'))
 # Create optical media using built-in IMAPI. Check each read before publishing the ISO.
 $fs=New-Object -ComObject IMAPI2FS.MsftFileSystemImage
 $fs.FileSystemsToCreate=3
 $fs.VolumeName='WINSETUP'
 $fs.Root.AddTree($src.FullName,$false)
 $img=$fs.CreateResultImage()
 Add-Type -TypeDefinition "using System; using System.IO; using System.Runtime.InteropServices; using System.Runtime.InteropServices.ComTypes; public class AnswerIso { public static void Save(object stream,string path,long bytes){var s=(IStream)stream;var b=new byte[32768];var n=Marshal.AllocHGlobal(4);try{using(var f=new FileStream(path,FileMode.CreateNew)){while(bytes>0){int k=(int)Math.Min(bytes,b.Length);s.Read(b,k,n);int read=Marshal.ReadInt32(n);if(read<=0||read>k)throw new EndOfStreamException();f.Write(b,0,read);bytes-=read;}}}finally{Marshal.FreeHGlobal(n);}}}"
 [AnswerIso]::Save($img.ImageStream,$part,([long]$img.TotalBlocks*$img.BlockSize))
 [IO.File]::Move($part,$iso)
 Write-Host 'Answer ISO ready. Tell the reviewer before booting.'
} finally {
 # Release IMAPI file handles before removing only the files created in this invocation.
 $img=$null;$fs=$null;[GC]::Collect();[GC]::WaitForPendingFinalizers()
 if($src){$answer=Join-Path $src.FullName 'autounattend.xml';if(Test-Path $answer){[IO.File]::Delete($answer)};[IO.Directory]::Delete($src.FullName)}
 if(Test-Path $part){[IO.File]::Delete($part)}
 [IO.Directory]::Delete($temp.FullName)
}