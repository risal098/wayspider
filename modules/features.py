from modules.fetch import *
from plugins.ocrpdf import *
from plugins.secjsfind import *
from plugins.subdomain import *
from plugins.urlparameter import *
from plugins.wpleak import *
from modules.content_keyword import *
from modules.continue_progress import *
import httpx
import asyncio
import json
import os
import argparse
import re
import ast
import time
import magic
import pandas as pd
from bs4 import BeautifulSoup
from io import BytesIO
from docx import Document
import phonenumbers
red = "\033[32m"
endred = "\033[32m"+"\033[0m"



def ensure_temp_cache_dir(foldername):
    if not os.path.exists(foldername):
        os.makedirs(foldername)
# url with status (status url)
def statusUrlFetcher(source, filename):
	print("fetching status url..")
	with open(source, "r", encoding="utf-8") as file, open(filename, "w", encoding="utf-8") as outfile:
		while (line := file.readline()):
			string = line.strip()
			templist = list(string.split())
			try:
				string = templist[4]+"  "+templist[2]
			except:
				string = templist[2]
			# outfile.write(string )
			outfile.write(string + "\n")

# url only txt
def urlFetcher(source, filename):
	print("fetching url..")
	with open(source, "r", encoding="utf-8") as file, open(filename, "w", encoding="utf-8") as outfile:
		while (line := file.readline()):
			string = line.strip()
			templist = list(string.split())
			string = templist[2]
			# outfile.write(string )
			outfile.write(string + "\n")

# wayback-url with status (status wayback-url)
def statusBypassFetcher(source, filename):
	print("fetching bypass url..")
	with open(source, "r", encoding="utf-8") as file, open(filename, "w", encoding="utf-8") as outfile:
		while (line := file.readline()):
			string = line.strip()
			templist = list(string.split())
			try:
				string = templist[4]+"  "+"https://web.archive.org/web/" + templist[1]+"/"+templist[2]
			
				if templist[4] == "200":
					outfile.write(string + "\n")
			except:
				continue

# status keyword initiate value
def statusInsert(keyword1, keyword2sens, keyword3, keyword4sens,	keyword_status):
	for x in keyword1:
		keyword_status["nonsens"][x] = 0
	for x in keyword2sens:
		keyword_status["sens"][x] = 0
	for x in keyword3:
		keyword_status["nonsens"][x] = 0
	for x in keyword4sens:
		keyword_status["sens"][x] = 0
	return keyword_status

# "common" keyword detection on URL
def commonKeywordFetcher(source, filename, keyword, keyword_status):
	with open(source, "r", encoding="utf-8") as file, open(filename, "w", encoding="utf-8") as outfile:
		while (line := file.readline()):
			target = line.strip()
			for x in keyword:
				if re.search(re.escape(x), target):
					outfile.write(target + "\n")
					keyword_status["sens"][x] = 1
	return keyword_status

# "common" non-sensitive keyword detection on URL
def commonNonSensKeywordFetcher(source, filename, keyword, keyword_status):
	with open(source, "r", encoding="utf-8") as file, open(filename, "w", encoding="utf-8") as outfile:
		while (line := file.readline()):
			target = line.strip()
			for x in keyword:
				if re.search(re.escape(x), target, re.IGNORECASE):
					outfile.write(target + "\n")
					keyword_status["nonsens"][x] = 1
	return keyword_status

# "user" keyword detection on URL
def userKeywordFetcher(source, filename, keyword, keyword_status):
	with open(source, "r", encoding="utf-8") as file, open(filename, "w", encoding="utf-8") as outfile:
		while (line := file.readline()):
			target = line.strip()
			for x in keyword:
				if re.search(re.escape(x), target):
					outfile.write(target + "\n")
					keyword_status["sens"][x] = 1
	return keyword_status

# "user" non-sensitive keyword detection on URL
def userNonSensKeywordFetcher(source, filename, keyword, keyword_status):
	with open(source, "r", encoding="utf-8") as file, open(filename, "w", encoding="utf-8") as outfile:
		while (line := file.readline()):
			target = line.strip()
			for x in keyword:
				if re.search(re.escape(x), target, re.IGNORECASE):
					outfile.write(target + "\n")
					keyword_status["nonsens"][x] = 1
	return keyword_status

# 
def getKeywordNonSensFromStatus(source, keyword):
	with open(source, "r", encoding="utf-8") as file:
		while (line := file.readline()):
			target = line.strip()
			if re.search(re.escape(keyword), target, re.IGNORECASE):
					print(target)


def getKeywordSensFromStatus(source, keyword):
	with open(source, "r", encoding="utf-8") as file:
		while (line := file.readline()):
			target = line.strip()
			if re.search(re.escape(keyword), target):
					print(target)

# write status to json file
def writeStatusFound(filename, keyword_status):
	with open(filename, "w", encoding="utf-8") as json_file:
		json.dump(keyword_status, json_file, indent=4)

# display keyword finding status from json file
def showStatus(filename):
	with open(filename, "r", encoding="utf-8") as json_file:
		data = json.load(json_file)
		print("== sensitive keyword ==")
		for key, value in data["sens"].items():
			if value == 0:
				print("\033[31m"+key+"\033[31m")
			else:
				print("\033[32m"+key+"\033[32m")
		print("\n\n\033[0m== non-sensitive keyword ==")
		for key, value in data["nonsens"].items():
			if value == 0:
				print("\033[31m"+key+"\033[31m")
			else:
				print("\033[32m"+key+"\033[32m")
		print("\033[0m")
		print("== end result ==")

# cek status url, mirip -sc httpx
def checkStatusUrl(url):
	try:
		response = requests.get(url)
		# Print only the HTTP status code
		print(response.status_code, " --response from internet")
	except requests.exceptions.RequestException as e:
		print(f"Error: {e}")  # Handle request errors

# get url from file, grep like dari keyword
def getUrlFromFile(source, url):
	with open(source, "r", encoding="utf-8") as file:
		# print('tes')
		while (line := file.readline()):
			target = line.strip()
			if re.search(re.escape(url), target, re.IGNORECASE):
					print(target)

# get url from file, grep like dari keyword
def getUrlRegexFromFile(source, url):
	with open(source, "r", encoding="utf-8") as file:
		# print('tes')
		while (line := file.readline()):
			target = line.strip()
			if re.search(url, target, re.IGNORECASE):
					print(target)

# dapet status real dan url bypass/wayback
def matchBypass(source, url):
	checkStatusUrl(url)
	getUrlFromFile(source, url)


def process_domain(
    domain,
    rawfilename,
    urlfilename,
    statusurlfilename,
    bypassfilename,
    subdomainfilename,
    subdomainonlyfilename,
    non_sens_name,
    sens_name,
    statusfoundfile,
    wpcfile,
    winfile,
    wpjsonfile,
    common_exp_non_sens,
    common_exp_sens,
    user_exp_non_sens,
    user_exp_sens,
    sens_keyword,
    non_sens_keyword,
	keyword_status
):
    # Prefix filenames with domain
    rawfilename = domain + "/" + rawfilename
    urlfilename = domain + "/" + urlfilename
    statusurlfilename = domain + "/" + statusurlfilename
    bypassfilename = domain + "/" + bypassfilename
    subdomainfilename = domain + "/" + subdomainfilename
    subdomainonlyfilename = domain + "/" + subdomainonlyfilename
    non_sens_name = domain + "/" + non_sens_name
    sens_name = domain + "/" + sens_name
    statusfoundfile = domain + "/" + statusfoundfile
    wpcfile = domain + "/" + wpcfile
    winfile = domain + "/" + winfile
    wpjsonfile = domain + "/" + wpjsonfile

    # keyword status initial
    keyword_status = statusInsert(
        common_exp_non_sens,
        common_exp_sens,
        user_exp_non_sens,
        user_exp_sens,
        keyword_status,
    )

    # Wayback & URL processing
    fetch_website_wayback(rawfilename, domain)
    urlFetcher(rawfilename, urlfilename)
    statusUrlFetcher(rawfilename, statusurlfilename)
    statusBypassFetcher(rawfilename, bypassfilename)

    # keyword scanning
    keyword_status = commonKeywordFetcher(
        urlfilename, sens_name, sens_keyword, keyword_status
    )
    keyword_status = userKeywordFetcher(
        urlfilename, sens_name, sens_keyword, keyword_status
    )
    keyword_status = commonNonSensKeywordFetcher(
        urlfilename, non_sens_name, non_sens_keyword, keyword_status
    )
    keyword_status = userNonSensKeywordFetcher(
        urlfilename, non_sens_name, non_sens_keyword, keyword_status
    )

    # write status
    writeStatusFound(statusfoundfile, keyword_status)

    # subdomain-related
    subdomainFetch(urlfilename, subdomainfilename)
    subdomainOnlyFetch(urlfilename, subdomainonlyfilename)

    # wp-content & wp-includes etc
    wpcontentFetch(urlfilename, wpcfile)
    wpincludeFetch(urlfilename, winfile)
    wpjsonuser(urlfilename, wpjsonfile)

    # display result
    showStatus(statusfoundfile)

    #url parameter
    get_url_param(urlfilename,domain)
	





# ======================================================================================
# =======================FITUR DETEKSI OTOMATIS=============================
def html_to_text(data):
    soup = BeautifulSoup(data, "html.parser")

    # remove noise
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()

    return soup.get_text(separator="\n")

def log_to_text(data):
    return data.decode("utf-8", errors="ignore")

def detect_type(data):
    mime = magic.from_buffer(data, mime=True)
    return mime

def xlsx_to_text(data):
    xls = pd.ExcelFile(BytesIO(data))
    texts = []

    for sheet in xls.sheet_names:
        df = xls.parse(sheet)
        texts.append(df.astype(str).to_csv(index=False))

    return "\n".join(texts)

def docx_to_text(data):
    doc = Document(BytesIO(data))

    texts = []

    # paragraphs
    for p in doc.paragraphs:
        if p.text.strip():
            texts.append(p.text)

    # tables (will be skipped if no tables present)
    for table in doc.tables:
        for row in table.rows:
            row_text = "\t".join(cell.text.strip() for cell in row.cells)
            if row_text:
                texts.append(row_text)

    return "\n".join(texts)

def extract_text_from_bytes(data):
    mime = detect_type(data)

    if mime == "application/pdf":
        return pdf_to_text(data)

    elif "spreadsheetml" in mime:
        return xlsx_to_text(data)

    elif "wordprocessingml" in mime:
        return docx_to_text(data)

    elif mime in ["text/plain", "application/sql"]:
        return data.decode("utf-8", errors="ignore")

    elif mime == "text/html":
        return html_to_text(data)

    else:
        return ""




            



def filter_automate_url(
	supported_automation_extension,
	exclude_keywords=[],
	input_file="bypass.txt",
	#input_file="upload5",
	output_file="filtered_auto.txt"
):
	end_pattern = re.compile("|".join(supported_automation_extension), re.IGNORECASE)

	with open(input_file, "r", encoding="utf-8") as infile, \
		 open(output_file, "w", encoding="utf-8") as outfile:

		for line in infile:
			url = line.strip()
			if not url:
				continue

			# match extension
			if not end_pattern.search(url):
				continue

			# exclusion logic
			lowered = url.lower()
			skip=0
			for word in exclude_keywords:
				if word in lowered:
					print(f"[EXCLUDED] {url}, {word}")
					skip=1
					break
			if skip==1:
				continue
			

			#if any(word in lowered for word in exclude_keywords):
				#print(f"[EXCLUDED] {url}, {lowered}")
				#continue

			print(f"[INCLUDED] {url}, {lowered}")
			# final write
			outfile.write(url + "\n")
			print(f"[MATCH] {url}")

	


def extract_phone_numbers(text):
	result=[]
	for match in phonenumbers.PhoneNumberMatcher(text, "ID"):
		result.append(match.raw_string)
	return result


def match_sens_keywords(text,keywords):
	result=[]
	compiled = {
    ext: re.compile(pattern, re.IGNORECASE)
    for ext, pattern in keywords.items()
				}
	for ext, rx in compiled.items():
		matches = rx.findall(text)
		if matches:
			foundkeyword=1
			print(f"{ext} matches:")
			for m in matches:
				#print("  ", m)
				result.append(m)
	return set(result+extract_phone_numbers(text))
def match_sens_jskeywords(text,keywords):
	result={}
	compiled = {
    ext: re.compile(pattern, re.IGNORECASE)
    for ext, pattern in keywords.items()
				}
	for ext, rx in compiled.items():
		matches = rx.findall(text)
		if matches:
			foundkeyword=1
			print(f"{ext} matches:")
			result[ext]=[]
			for m in matches:
				result[ext] = result.get(ext, []) + [m]
	return result

def wayback_url_fetcher(input_file):
	with open(input_file, "r", encoding="utf-8") as infile:
		for line in infile:
			url = line.strip()
			url = url.split()
			url=url[1]
			response=requests.get(url)
			if response.status_code==200:
				data=response.content
				text=extract_text_from_bytes(data)
				textfound=match_sens_keywords(text,sensitive_content_keyword)
				if textfound!=set():
					print(red+"[SENSITIVE CONTENT FOUND] "+url+endred)
					print(textfound)


def get_url_param(input_file="url.txt",domain=None):
	cleaned_urls=clean_urls(input_file)
	if domain is not None:
		path=f"{domain}/urlparams.txt"
	else:
		path="urlparams.txt"
	with open(path, "w") as f:
		for url in cleaned_urls:
			if "?" in url:
				f.write(url + "\n")



def filterjsurl(input_file="url.txt",domain=None):
	if domain is not None:
		path=f"{domain}/jscleanurlsecret.txt"
		ensure_temp_cache_dir(domain)
	else:
		path="jscleanurlsecret.txt"
	counturl=0
	with open(path, "w") as out, open(input_file, "r", encoding="utf-8") as file:
			while (line := file.readline()):
						counturl+=1
						string = line.strip()
						url = string
						lower = url.lower()
						if not lower.endswith(".js"):
							#print(lower)
							continue
						if any(k.lower() in lower for k in js_skip_keywords):
								continue
						print(counturl," URL: ")
						out.write(url + "\n")

async def helper_check_url(client, url):
    try:
        response = await client.head(url, timeout=5)
        return url, response.status_code
    except Exception:
        return url, None

async def checkurlstatus(input_file="jscleanurlsecret.txt",domain=None,output_file="jscleanurlalive.txt"):
    if domain is not None:
        path=f"{domain}/{input_file}" #path =input_file


    else:
        path=input_file
    urls = [line.strip() for line in open(path, "r", encoding="utf-8") if line.strip()]
    alive = []
    print("start check aliveness")
    async with httpx.AsyncClient() as client:
        results = await asyncio.gather(*(helper_check_url(client, url) for url in urls))
    print("end check aliveness")   
    for url, status in results:
        if status == 200:
            alive.append(url)
            print(f"[ALIVE] {url} -> {status}")
        else:
            print(f"[DEAD]  {url}")
    with open(output_file, "w") as f:
        for url in alive:
            f.write(url + "\n")

def checkjsifhtml(content)->bool:
    first_45 = content[:45].lower()
    last_10 = content[-10:].lower()

    # reject if first 45 chars contain html indicators
    if any(keyword in first_45 for keyword in ("doctype", "html")):
        return False

    # reject if last 10 chars contain closing html indicator
    if "</html>" in last_10:
        return False
    return True
def jsfindsecret(input_file="jscleanurlalive.txt",domain=None,output_file="jsfindsecret.txt"):
	cleaned_urls=clean_urls(input_file)
	if domain is not None:
		path=f"{domain}/{output_file}"
	else:
		path=output_file
	with open(path, "w") as f:
		for url in cleaned_urls:
			if url.endswith(".js"):
				print("[ + ] URL: "+url)
				file = send_request(url) 
				if checkjsifhtml(file)==False:
					print("  [ - ] Skipped, looks like HTML content.")
					continue
				matched = parser_file(file,"all") 
				if matched!=[]:
					#f.write(f"File: {url}\n")
					print(red+"[SENSITIVE CONTENT FOUND] "+url+endred)
					for match in matched:
						#f.write("  "+match+"\n")
						print("  "+match)


def getjsurlclean(input_file="url.txt",domain=None):
	filterjsurl(input_file,domain)
	asyncio.run(checkurlstatus("jscleanurlsecret.txt",domain,"jscleanurlalive.txt"))


#asyncio.run(main())
