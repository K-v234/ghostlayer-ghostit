' Legitimate workload (Windows Script Host): a logon-script style inventory. Reads the registry and a folder listing, runs two built-in tools, writes a log,
' makes three HTTP calls to the runner's loopback listener at irregular intervals, deletes the log.
Option Explicit
Dim sh, fso, env, w, log, i, fl, http, f, c
Set sh = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
Set env = sh.Environment("Process")
w = env("GL_WORK")
If Not fso.FileExists(w & "\.glmarker") Then WScript.Quit 2
log = w & "\inv.log"
Set f = fso.CreateTextFile(log, True)
On Error Resume Next
f.WriteLine sh.RegRead("HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProductName")
c = 0
For Each fl In fso.GetFolder(sh.ExpandEnvironmentStrings("%SystemRoot%")).Files
  c = c + 1
  If c > 40 Then Exit For
  f.WriteLine fl.Name
Next
f.Close
sh.Run "cmd.exe /d /c ipconfig >nul", 0, True
sh.Run "cmd.exe /d /c whoami >nul", 0, True
Randomize
For i = 1 To 3
  Set http = CreateObject("MSXML2.ServerXMLHTTP.6.0")
  http.setTimeouts 1000, 1000, 1000, 1000
  http.open "GET", "http://" & env("GL_ADDR") & ":" & env("GL_PORT") & "/", False
  http.send
  WScript.Sleep 500 + Int(Rnd() * 3000)
Next
fso.DeleteFile log, True
WScript.Quit 0
