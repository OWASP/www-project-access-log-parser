import csv
import re
import sys
import time
strLineBeginingRE = r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)" #regex to ensure each line starts with valid value. Set to "" to disable. default regex is for common log format and should be disabled or modfied for other formats
strdateFormat = "%d/%b/%Y:%H:%M:%S"
max_detection_lines = 50 #number of lines to try before giving up on auto-detection (skips blank/truncated lines)
dict_header_info = {}

def get_log_format(strInputFpath, inputEncoding,quote_char, keep_last_header=True):
  #keep_last_header: a file whose format is not recognized gets the header of the file before it
  if not keep_last_header:
    dict_header_info.clear()
  list_header = []
  first_row_read = False
  bool_iis_marker = False
  bool_json_marker = False
  lines_tried = 0
  #detection only needs the structure: an undecodable byte (the file is then read again with the fallback encoding)
  #or a NUL byte must not stop the run before fileProcess starts
  with open(strInputFpath, "rt", encoding=inputEncoding, errors="replace") as f:
    for line in f:
       line = line.replace("\0", "")
       if first_row_read == True or lines_tried >= max_detection_lines:
         break
       #print(line.rstrip())
       if line == "[\n":
         bool_json_marker = True
       if line.strip() != "" and line[0] != "#":
        lines_tried += 1
        logreader = csv.reader(line.splitlines(), delimiter=' ', quotechar=quote_char)
        for row in logreader:
          #print(row)
          if not row:
            continue
          try:
            list_header = detect_clf_header(row)
          except (IndexError, ValueError):
            #Line is truncated or malformed. Try the next line instead of crashing.
            print(f"Warning! Could not detect log format from line {lines_tried}; trying the next line")
            continue
          first_row_read = True
          if list_header:
            dict_header_info["header_row"] = list_header
            dict_header_info["iis"] = False

       if "#Software: Microsoft Internet Information Services" in line:
         bool_iis_marker = True
       elif "#Fields: " in line:
         tmp_header = line.replace("#Fields: ","").rstrip()
         list_header = tmp_header.split()
         #print(list_header)
         dict_header_info["header_row"] = list_header
         dict_header_info["iis"] = True
         break
  #dict_return = {"bool_iis":bool_iis_marker, "dict_columns":dict_header_info}  
  if bool_json_marker and dict_header_info == {}: #failure to parse logs that appear to be JSON
     dict_header_info["iis"] = False
     dict_header_info["json"] = True
  #Always return the keys callers rely on, even if detection failed
  dict_header_info.setdefault("iis", False)
  dict_header_info.setdefault("header_row", [])
  return dict_header_info

def get_file_format(strInputFpath, inputEncoding, quote_char):
  """
  Returns (True if the file is an IIS log, its number of columns or 0 if unknown).
  The columns are counted on the line get_log_format takes the header from, so a truncated line before it does not matter.
  Unlike get_log_format this keeps nothing between files, so several threads can use it at once.
  """
  lines_tried = 0
  with open(strInputFpath, "rt", encoding=inputEncoding, errors="replace") as f:
    for line in f:
      line = line.replace("\0", "")
      if line.startswith("#Fields:"):
        return True, 0
      if line.strip() == "" or line[0] == "#":
        continue
      lines_tried += 1
      if lines_tried > max_detection_lines:
        break
      try:
        row = next(csv.reader([line], delimiter=' ', quotechar=quote_char))
        return False, len(row) if detect_clf_header(row) else 0
      except (IndexError, ValueError, csv.Error):
        continue #truncated or malformed: try the next line
  return False, 0

def detect_clf_header(row):
  """
  Build a header list for a Common/Combined Log Format row.
  Returns [] if the row does not start with an IP address.
  Raises IndexError if the row is too short to be a complete CLF entry.
  """
  bool_date_found = False
  bool_request_ending = False # this was added to track the request column. Set to true once "HTTP/" is encountered. Example: HTTP/1.1"
  list_header = []
  boolMatch = re.match(strLineBeginingRE, row[0])
  if boolMatch:
    list_header = ["ip"]
    if row[1] == "-":
      list_header.append("identd")
      list_header.append("user")
    if bool_date_found == False and row[3][0:1] == "[":# format date time
      try:
        time.strptime( row[3][1:], strdateFormat)
      except ValueError:
        print("Warning! Date format does not match the default. Update strdateFormat variable with correct values")
      list_header.append("time")
      list_header.append("offset")
      offset = 0
      if ('GET' in row[5] or 'POST' in row[5] or 'PUT' in row[5]  or 'HEAD' in row[5]  or 'PUT' in row[5]  or 'DELETE' in row[5]) and bool_request_ending == False:
        if 'HTTP/' in row[5]:
          list_header.append("request")
          bool_request_ending = True
          offset = -2 # column combines request, method, and resource
        else:
          list_header.append("method")
          list_header.append("resource")
          if  'HTTP/' in row[7]:
            list_header.append("protocol")
        if row[8 + offset].isnumeric() == True and (row[9 + offset].isnumeric() == True or row[9 + offset] == "-"): #if this is the request column and next two columns are numeric then 
          list_header.append("status")
          list_header.append("size")
        #print(len(row))
        if len(row) > 11 + offset:
          list_header.append("referrer")
          list_header.append("useragent")
        if len(row) > 12 + offset:
          x = range(len(row) - (12 + offset))
          for n in x:
            list_header.append("field" + str(n))
  return list_header

def parse_supplied_header(supplied_header):
  if "," in supplied_header:
    #csv reading, so quoted names like "ip","user" lose their quotes
    list_header = [name.strip() for name in next(csv.reader([supplied_header]))]
  elif "\t" in supplied_header:
    list_header = supplied_header.split("\t")
  elif " " in supplied_header:
    list_header = supplied_header.split(" ")
  else:
    list_header = [supplied_header] #one column log, one name
  dict_header_info["header_row"] = list_header
  return dict_header_info

def query_yes_no(question, default="yes"):#https://stackoverflow.com/questions/3041986/apt-command-line-interface-like-yes-no-input
    """Ask a yes/no question via raw_input() and return their answer.

    "question" is a string that is presented to the user.
    "default" is the presumed answer if the user just hits <Enter>.
            It must be "yes" (the default), "no" or None (meaning
            an answer is required of the user).

    The "answer" return value is True for "yes" or False for "no".
    """
    valid = {"yes": True, "y": True, "ye": True, "no": False, "n": False}
    if default is None:
        prompt = " [y/n] "
    elif default == "yes":
        prompt = " [Y/n] "
    elif default == "no":
        prompt = " [y/N] "
    else:
        raise ValueError("invalid default answer: '%s'" % default)
    while True:
        sys.stdout.write(question + prompt)
        choice = input().lower()
        if default is not None and choice == "":
            return valid[default]
        elif choice in valid:
            return valid[choice]
        else:
            sys.stdout.write("Please respond with 'yes' or 'no' " "(or 'y' or 'n').\n")