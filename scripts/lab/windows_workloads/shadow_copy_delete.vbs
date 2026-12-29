' Harmless simulation (Windows Script Host): a COPY of whoami.exe named like a backup-destruction tool, called with its destructive arguments. It can delete nothing.
Option Explicit
Dim sh, fso, env, w, f, args
Set sh = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
Set env = sh.Environment("Process")
w = env("GL_WORK")
If Not fso.FileExists(w & "\.glmarker") Then WScript.Quit 2
If env("GL_VARIANT") = "test" Then
  f = w & "\wbadmin.exe": args = " delete catalog -quiet"
Else
  f = w & "\vssadmin.exe": args = " delete shadows /all /quiet"
End If
fso.CopyFile sh.ExpandEnvironmentStrings("%SystemRoot%") & "\System32\whoami.exe", f, True
sh.Run """" & f & """" & args, 0, True
On Error Resume Next
fso.DeleteFile f, True
WScript.Quit 0
