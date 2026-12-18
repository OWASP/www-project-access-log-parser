#Input a log file that contains encoded text
#this script will replace hex (0x), ASCII, Unicode percent encoded characters, and interpreted CHAR() commands. 

#Copyright (c) 2026 Ryan Boyle randomrhythm@rhythmengineering.com.
#Copyright (c) 2012 Jenny Qian.
#All rights reserved.

#This program is free software: you can redistribute it and/or modify
#it under the terms of the GNU General Public License as published by
#the Free Software Foundation, either version 3 of the License, or
#(at your option) any later version.

#This program is distributed in the hope that it will be useful,
#but WITHOUT ANY WARRANTY; without even the implied warranty of
#MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#GNU General Public License for more details.

#You should have received a copy of the GNU General Public License
#along with this program.  If not, see <http://www.gnu.org/licenses/>.

import codecs
import re
import string
import sys
import unicodedata
import binascii
inputEncoding = "utf-8"

def build_cli_parser():
    parser = OptionParser(usage="%prog [options]", description="Deobfuscate URL in log file")
    parser.add_option("-i", "--input", action="store", default=None, dest="strinputfpath",
                      help="Path to log file that will be deobfuscated")
    parser.add_option("-o", "--output", action="store", default=None, dest="stroutputfpath",
                      help="Deobfuscated log output file path")
    parser.add_option("-l", "--loginteresting", action="store_true", default=False, dest="boolInteresting",
                      help="True or False value if interesting encoding should be logged")

    return parser

#Characters that change how text displays or where a line breaks without showing themselves: bidi
#overrides and isolates (U+202E), zero-width and other format characters (U+200B, U+FEFF), line and
#paragraph separators (U+2028, U+2029) and control characters other than tab, CR and LF (NEL U+0085).
#Decoded text can hold them, so output shows them as \\uXXXX instead. Only for display: rules should
#keep matching the decoded text itself, where a payload's U+2028 is a real character
def makeVisible(text):
    out = []
    for ch in text:
        if ch in "\t\r\n" or unicodedata.category(ch) not in ("Cf", "Cc", "Zl", "Zp"):
            out.append(ch)
        elif ord(ch) > 0xFFFF:
            out.append("\\U%08X" % ord(ch))
        else:
            out.append("\\u%04X" % ord(ch))
    return "".join(out)


def urldecode(url):
    """
    Decode an encoded url. https://github.com/jennyq/urldecode

    Usage: 
    url = 'http://www.example.com/this%20is%20my%20test%20%26%20%23%24'
    decoded_url = urldecode(url)

    This variant excludes NUL (%00) bytes from the decoded result.
    """
    if url.find(" ") == -1:
        url = url.replace("+", " ")
        
    if not percentRun.search(url):
        return url
    return percentRun.sub(_decodePercentRun, url)


#A run of %XX escapes is one byte string, decoded as UTF-8 so %E2%80%9D is one character (U+201D)
#instead of three. Bytes that are not valid UTF-8 (overlong %C0%AE, a lone %FF, a cut-off sequence)
#keep the one-character-per-byte Latin-1 form, so encoding tricks stay visible as they always were.
#NUL is removed after decoding: a %00 inside a sequence breaks it rather than being skipped over
percentRun = re.compile("(?:%[0-9A-Fa-f]{2})+")

def _latin1Fallback(error):
    #codec error handler: each byte that is not valid UTF-8 becomes the Latin-1 character with its value
    return (error.object[error.start:error.end].decode("latin-1"), error.end)

codecs.register_error("deobfuscate_latin1", _latin1Fallback)

def _decodePercentRun(match):
    data = bytes.fromhex(match.group(0).replace("%", ""))
    return data.decode("utf-8", "deobfuscate_latin1").replace("\x00", "")


#%uXXXX is the non-standard Unicode escape IIS accepts. A UTF-16 surrogate pair (%uD83D%uDE00) is one character
unicodeEscapePair = re.compile("%u(d[89ab][0-9a-f]{2})%u(d[c-f][0-9a-f]{2})", re.IGNORECASE)
unicodeEscape = re.compile("%u([0-9a-f]{4})", re.IGNORECASE)

def replaceUnicodeChar(strUurl):
    """
    replace %uXXXX with the character it encodes, keeping all other text. A %u not followed by four hex digits
    stays as it is, and so does a lone surrogate (%uD800-%uDFFF), which cannot be written to a UTF-8 file
    """
    if '%u' not in strUurl and '%U' not in strUurl:
      return strUurl

    def pairToChar(m):
      intHigh, intLow = int(m.group(1), 16), int(m.group(2), 16)
      return chr(0x10000 + ((intHigh - 0xD800) << 10) + (intLow - 0xDC00))

    def escapeToChar(m):
      intCode = int(m.group(1), 16)
      if 0xD800 <= intCode <= 0xDFFF:
        return m.group(0)
      return chr(intCode)

    return unicodeEscape.sub(escapeToChar, unicodeEscapePair.sub(pairToChar, strUurl))
    

def HexDecode(strhURL, strHexIdentifier):
    """
    replace hex variable with characters
    """
    boolFirstLine = True
    strHexDecoded = ""
    if 'declare' in strhURL.lower() and '@' in strhURL and '=' in strhURL and 'set' in strhURL.lower() and strHexIdentifier in strhURL:
      strTmpHex = ""
      if strHexIdentifier in strhURL:
        urllist = strhURL.split(strHexIdentifier)
      for strTmpUlistItem in urllist:
        strTmpHex = ""
        if boolFirstLine == True: #first entry has no hex value
          boolFirstLine = False
        else: #check and parse hex value
          for strTmpChar in strTmpUlistItem:
            if all(c in string.hexdigits for c in strTmpChar):
              strTmpHex = strTmpHex + strTmpChar
            else:
              break
        if strTmpHex != "":
          #print (strTmpUlistItem, strTmpHex)
          intHexLen = len(strTmpHex)
          if intHexLen > 1 and (intHexLen % 2) == 0: #ensure proper length for conversion
            #one character per byte: an SQL hex literal holds bytes, not Python escapes (unicode_escape raised on 0x5C78, "\x")
            strHexDecoded = strHexDecoded + binascii.unhexlify(strTmpHex).decode('latin-1') + strhURL.replace(strHexDecoded + strHexIdentifier + strTmpHex, "", 1)
          else:
            strHexDecoded = strHexDecoded + strTmpUlistItem
        else:
          strHexDecoded = strHexDecoded + strTmpUlistItem
    else:
      strHexDecoded = strhURL
    return strHexDecoded
   
    

#CHAR(n), CHR(n) and NCHAR(n) in any case. Not the end of a longer name: VARCHAR(9) is a type, not a tab
charFunction = re.compile(r"(?<![0-9a-z_])(n?char|chr)\(([0-9]+)\)", re.IGNORECASE)

def replaceChar(strEURL):
    """
    replace CHAR(n), CHR(n) and NCHAR(n) with the character, keeping all other text. A number over 256 stays as it
    is, and so does 0: urldecode drops NUL bytes too
    """
    def charToText(m):
      intCode = int(m.group(2))
      if intCode == 0 or intCode > 256:
        return m.group(0)
      return chr(intCode)

    return charFunction.sub(charToText, strEURL)

def replaceString(strInputLine, strMatchText, strReplace):
    strReplaceReturn = strInputLine
    strManipulate = strInputLine[:-2]#dont match EOL chars
    if strMatchText in strManipulate:
        strReplaceReturn = strManipulate.replace(strMatchText, strReplace)
        strReplaceReturn = strReplaceReturn + strInputLine[-2:] #add back EOL chars
    return strReplaceReturn
