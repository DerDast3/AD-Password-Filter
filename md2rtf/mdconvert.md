# mdconvert — Markdown nach RTF auf der Kommandozeile

Konvertiert eine Markdown-Datei in ein RTF-Dokument (reines ASCII-RTF,
automatisch berechnete Tabellenspalten, keine Viewer-Sonderlinks).

## Benutzung

    ./mdconvert <eingabe.md> <ausgabe.rtf>

Beispiel:

    ./mdconvert README.md README.rtf

Die Ausgabedatei wird überschrieben, falls sie schon existiert.

## Exit-Codes

| Code | Bedeutung |
|---|---|
| 0 | ok |
| 1 | Eingabedatei nicht lesbar oder Encoding nicht unterstützt |
| 2 | falsche Argumente (usage) |

## Was der Konverter kann

Überschriften, Absätze, Fett/Kursiv/Durchgestrichen, Code (inline und
Blöcke mit grauem Hintergrund), Tabellen mit automatisch berechneten
Spaltenbreiten, nummerierte und ungeordnete Listen mit hängendem Einzug,
Fußnoten (als [N]-Marken), Links (blau, klickbar in Word/LibreOffice),
Trennlinien und Blockquotes.

## Unter Windows

Dasselbe kann das Viewer-Programm `mdrtf.exe` von der Kommandozeile:

    mdrtf.exe convert <eingabe.md> <ausgabe.rtf>
