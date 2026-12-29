' Harmless simulation (Windows Script Host): regular HTTP calls to the runner's loopback listener (nothing leaves this PC).
' dev: 6 calls 1 s apart. test: 8 calls 2 s apart. The listener never answers, so each call times out after 1 s; that is expected.
Option Explicit
Dim sh, fso, env, n, gap, i, http
Set sh = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
Set env = sh.Environment("Process")
If Not fso.FileExists(env("GL_WORK") & "\.glmarker") Then WScript.Quit 2
If env("GL_VARIANT") = "test" Then
  n = 8: gap = 2000
Else
  n = 6: gap = 1000
End If
For i = 1 To n
  On Error Resume Next
  Set http = CreateObject("MSXML2.ServerXMLHTTP.6.0")
  http.setTimeouts 1000, 1000, 1000, 1000
  http.open "GET", "http://" & env("GL_ADDR") & ":" & env("GL_PORT") & "/", False
  http.send
  On Error GoTo 0
  WScript.Sleep gap
Next
WScript.Quit 0
