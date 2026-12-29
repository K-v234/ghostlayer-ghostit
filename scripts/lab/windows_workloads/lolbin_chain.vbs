' Harmless simulation (Windows Script Host): an interpreter starting further interpreters and a built-in hashing tool. Same shape as the cmd and python versions.
Option Explicit
Dim sh, fso, env, pool
Set sh = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
Set env = sh.Environment("Process")
If Not fso.FileExists(env("GL_WORK") & "\.glmarker") Then WScript.Quit 2
pool = env("GL_POOL")
If env("GL_VARIANT") = "test" Then
  sh.Run "cmd.exe /d /c cmd.exe /d /c cmd.exe /d /c certutil.exe -hashfile " & pool & " MD5 >nul", 0, True
  sh.Run "cmd.exe /d /c hostname >nul", 0, True
Else
  sh.Run "cmd.exe /d /c cmd.exe /d /c certutil.exe -hashfile " & pool & " SHA256 >nul", 0, True
  sh.Run "cmd.exe /d /c whoami >nul", 0, True
End If
WScript.Quit 0
