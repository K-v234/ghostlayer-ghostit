' Harmless simulation (Windows Script Host): a call to this PC's own LAN address on a slow, jittered timer (the traffic never leaves the PC).
' dev: 4 to 6 s apart. test: 7 to 9 s apart.
Option Explicit
Dim sh, fso, env, lo, i, http
Set sh = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
Set env = sh.Environment("Process")
If Not fso.FileExists(env("GL_WORK") & "\.glmarker") Then WScript.Quit 2
If env("GL_VARIANT") = "test" Then lo = 7000 Else lo = 4000
Randomize
For i = 1 To 6
  On Error Resume Next
  Set http = CreateObject("MSXML2.ServerXMLHTTP.6.0")
  http.setTimeouts 1000, 1000, 1000, 1000
  http.open "POST", "http://" & env("GL_ADDR") & ":" & env("GL_PORT") & "/", False
  http.send String(200, "x")
  On Error GoTo 0
  WScript.Sleep lo + Int(Rnd() * 2000)
Next
WScript.Quit 0
