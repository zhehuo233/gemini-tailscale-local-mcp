Set fso = CreateObject("Scripting.FileSystemObject")
scriptsWinDir = fso.GetParentFolderName(WScript.ScriptFullName)
scriptsDir = fso.GetParentFolderName(scriptsWinDir)
repoRoot = fso.GetParentFolderName(scriptsDir)

Set sh = CreateObject("WScript.Shell")
sh.CurrentDirectory = repoRoot

nodeExe = "node.exe"
If fso.FileExists("C:\Program Files\nodejs\node.exe") Then
  nodeExe = "C:\Program Files\nodejs\node.exe"
End If

sh.Run """" & nodeExe & """ """ & repoRoot & "\server.mjs""", 0, False
