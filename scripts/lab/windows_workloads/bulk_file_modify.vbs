' Harmless simulation (Windows Script Host, VBScript): copies the random pool to N marker documents in the lab folder, renames each to a new extension, deletes them.
Option Explicit
Dim sh, fso, env, w, pool, n, base, ext, nw, i, p
Set sh = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
Set env = sh.Environment("Process")
w = env("GL_WORK"): pool = env("GL_POOL")
If Not fso.FileExists(w & "\.glmarker") Then WScript.Quit 2
If env("GL_VARIANT") = "test" Then
  n = 60: base = "report_": ext = ".xlsx": nw = ".id-7F3A.enc"
Else
  n = 40: base = "doc": ext = ".docx": nw = ".locked"
End If
For i = 1 To n
  p = w & "\" & base & i & ext
  fso.CopyFile pool, p, True
  fso.MoveFile p, p & nw
Next
On Error Resume Next
For i = 1 To n
  fso.DeleteFile w & "\" & base & i & ext & nw, True
Next
WScript.Quit 0
