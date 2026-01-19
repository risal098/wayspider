from modules.fetch import *
from plugins.ocrpdf import *
from plugins.secjsfind import *
from plugins.subdomain import *
from plugins.urlparameter import *
from plugins.wpleak import *
from modules.content_keyword import *
from modules.continue_progress import *
import modules.global_state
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
from concurrent.futures import ThreadPoolExecutor
import csv
import subprocess
import asyncio
import aiohttp
import aiofiles
red = "\033[32m"
endred = "\033[32m"+"\033[0m"
CONCURRENCY = 50      
TIMEOUT = 10          
sem = asyncio.Semaphore(CONCURRENCY)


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
				if re.search(x, target):
					outfile.write(target + "\n")
					keyword_status["sens"][x] = 1
	return keyword_status

# "common" non-sensitive keyword detection on URL
def commonNonSensKeywordFetcher(source, filename, keyword, keyword_status):
	with open(source, "r", encoding="utf-8") as file, open(filename, "w", encoding="utf-8") as outfile:
		while (line := file.readline()):
			target = line.strip()
			for x in keyword:
				if re.search(x, target, re.IGNORECASE):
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
	
	#continue progress json
    initContinueJson(domain+"/continue_progress.json")
    initContinueCsv(filename=domain+"/sens_result.csv")

	# js clean url
    filterjsurl(urlfilename,domain=domain)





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
	try:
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
			modules.global_state.parsing_status="UNKOWN"
			return ""
	except KeyboardInterrupt:
		raise
	except Exception as e:
		print(f"Error extracting text: {e}")
		return ""




            



def filter_automate_url(
	supported_automation_extension,
	exclude_keywords=[],
	input_file="bypass.txt",
	#input_file="upload5",
	output_file="filtered_auto.txt"
):
	end_pattern = re.compile("|".join(supported_automation_extension), re.IGNORECASE)
	print(supported_automation_extension)

	with open(input_file, "r", encoding="utf-8") as infile, \
		 open(output_file, "w", encoding="utf-8") as outfile:

		for line in infile:
			url = line.strip()
			#time.sleep(0.01)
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
	#print("ce",result)
	return result


def match_sens_keywords(text,keywords):
	result=[]
	resultdict={}
	compiled = {
    ext: re.compile(pattern, re.IGNORECASE)
    for ext, pattern in keywords.items()
				}
	for ext, rx in compiled.items():
		matches = rx.findall(text)
		#print("")
		if matches:
			#print("found keyword in ext:",ext)
			foundkeyword=1
			#print(f"{ext} matches:")
			resultdict[ext]=[]
			for m in matches:
				#print("  ", m)
				result.append(m)
				resultdict[ext] = resultdict.get(ext, []) + [m]
	phone_number=extract_phone_numbers(text)
	if phone_number!=[]:
		resultdict["phone_number"]=set(phone_number)
	if resultdict=={}:
		return set()
	resultdict={key: set(value) for key, value in resultdict.items()}
	#print("ce",result	)
	return resultdict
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
	startreq=time.time()
	special_pdf_keywords = re.compile("|".join(special_pdf), re.IGNORECASE)
	if not os.path.exists("filtered_auto.txt"):
		print("filtered_auto.txt not found, auto run filter defaul")
		filter_automate_url(supported_automation_extension_list[1])
		#return
	with open(input_file, "r", encoding="utf-8") as infile,  open("sensitive_content_found.txt","a") as f,  open("parse_error.txt","a") as parse_f:
		print("start sensitive content keyword checking..")
		continue_url=loadContinueFromJson("continue_progress.json")
		continue_csv=loaddatacsv(filename="sens_result.csv")
		#print("continue csv",continue_csv)
		latest_url=continue_url["latest_url_basic"]
		continue_url_status=False
		for line in infile:
			url = line.strip()
			url = url.split()
			url=url[1]
			modules.global_state.parsing_status="normal"
			#print("processing url:",url)
			#print(latest_url=="")
			if  (latest_url=="" and continue_url_status==False):
				continue_url_status=True
			elif url==latest_url :
				continue_url_status=True
				continue 
			elif url!=latest_url and continue_url_status==False:
				continue

			if continue_url_status==True :
				print("continue from latest url:",latest_url,"\n\nand now process",url)
				retry_count=0
				while True:
					try:
						url = line.strip()
						url = url.split()
						url=url[1]
						print("fetching",url)
						response=requests.get(url)
						if response.status_code==200:
							data=response.content
							text=extract_text_from_bytes(data)
							starttime = time.time()
							print("matching keyword..")
							textfound=match_sens_keywords(text,sensitive_content_keyword)
							print("matching keyword",time.time()-starttime)
							print(text)
							if textfound==set() and special_pdf_keywords.search(url):
								modules.global_state.parsing_status="normal"
								print("special pdf keyword found in url, we gonna fight one more time..")
								pdf_data = io.BytesIO(data)  # Wrap binary content in BytesIO
								doc = fitz.open(stream=pdf_data, filetype="pdf")  # Open the PDF
								ocr_text=pdf_to_images_in_memory2(doc) + pdftext_to_text(data)
								print(ocr_text)
								textfound=match_sens_keywords(ocr_text,sensitive_content_keyword)
							if textfound!=set() :
								print(red+"[SENSITIVE CONTENT FOUND] "+url+endred)
								f.write(f"URL: {url}\n")
								#print(textfound)
								countsens=initCountModelCsv()
								continue_csv["url"].append(url)	
								for key,value in textfound.items():
									f.write(f"  [*] Found keyword type: {key}\n")
									countsens[key]=1
									if key=="phone_number":
										for phone in value:
											print(" --|>  Phone Number Found"+'\t->>\t'+phone)
											f.write(" --|>  Phone Number Found"+'\t->>\t'+phone + "\n")
										continue_csv["phone_number"].append(len(value))
									else:
										for match in value:
											#print("  "+match+"\n")
											match=(key+'\t->>\t'+match.encode('ascii','ignore').decode('utf-8'))
											print(" --|>  ",(match))
											f.write(" --|>  " + match + "\n")
										continue_csv[key].append(len(value))
								for key,value in countsens.items():
									if value==0:
										continue_csv[key].append(0)
								f.write(f"===<>===[END URL CONTENT]=<>==<>===\n")
							elif modules.global_state.parsing_status=="UNKOWN":
								print(red+"[PARSING ERROR] "+url+endred)
								parse_f.write(f"{url}\n")
								# do nothing, skip this url
						continue_url["latest_url_basic"]=url
						saveContinueToJson("continue_progress.json",continue_url)
						savedatacsv("sens_result.csv",continue_csv)
						endreq=time.time()
						print("total time process so far:",endreq-startreq)
						time.sleep(4.1)
						break
					except (requests.exceptions.ConnectionError,requests.exceptions.ReadTimeout,):
						print("server rate limit/error, please wait for neutralized",line,"\n\n")
						time.sleep(9.1)
						print("retrying",line,"\n\n")
						retry_count+=1
					if retry_count>=6:
						print("skip this url after 6 retries",line,"\n\n")
						endreq=time.time()
						print("total time process so far:",endreq-startreq)
						print(red+"[REQUEST ERROR] "+url+endred)
						parse_f.write(f"{url}\n")
						break
					endreq=time.time()
					print("total time process so far:",endreq-startreq)

					
                 
                    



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
						#print(counturl," URL: ")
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

def checkjsifhtml(r)->bool:
	content_type = r.headers.get("Content-Type", "").lower()
	if "javascript" in content_type:
		return True
	else:
		return False

    
def jsfindsecret(input_file="jscleanurlalive.txt",domain=None,output_file="jsfindsecret.txt"):
	if domain is not None:
		path=f"{domain}/{output_file}"
		output_file=f"{domain}/{output_file}"
		input_file=f"{domain}/{input_file}"
		ensure_temp_cache_dir(domain)
	else:
		path=output_file
	with open(input_file, "r", encoding="utf-8") as file:
		cleaned_urls = set()
		while (line := file.readline()):
			line = line.strip()
			url=line
			cleaned_urls.add(url)
	
	with open(path, "a") as f:
		print("start js secret finding..",len(cleaned_urls),"urls to process")
		continue_url=loadContinueFromJson("continue_progress.json")
		latest_url=continue_url["latest_url_js"]
		continue_url_status=False
		for url in cleaned_urls:
			if  (latest_url=="" and continue_url_status==False):
				continue_url_status=True
			elif url==latest_url :
				continue_url_status=True
				continue 
			elif url!=latest_url and continue_url_status==False:
				continue
			if continue_url_status==True :
				print("continue from latest url:",latest_url,"\n\nand now process",url)
				retry_count=0
				while True:
					try:
						if url.endswith(".js"):
							#print("[ + ] URL: "+url)
							print("fetching",url)
							r= requests.get(url, timeout=10)
							if checkjsifhtml(r) ==False:
								print("  [ - ] Skipped, looks like HTML content.")
								break
							file = send_request(url) 
							#if checkjsifhtml(file)==False:
							#	print("  [ - ] Skipped, looks like HTML content.")
							#	continue
							#f.write("[ + ] URL: "+url + "\n")
							matched = parser_file(file,"all") 
							if matched!=[]:
								f.write(f"URL: {url}\n")
								print(red+"[SENSITIVE CONTENT FOUND] "+url+endred)
								matchcount=0
								for match in matched:
									#f.write("  "+match+"\n")
									match=(match.get('name')+'\t->\t'+match.get('matched').encode('ascii','ignore').decode('utf-8'))
									print(" -->  ",(match))
									f.write(" -->  " + match + "\n")
									matchcount+=1
						continue_url["latest_url_js"]=url
						saveContinueToJson("continue_progress.json",continue_url)
						break
					except (requests.exceptions.ConnectionError,requests.exceptions.ReadTimeout):
							print("server rate limit/error, please wait for neutralized",url,"\n\n")
							time.sleep(9.1)
							print("retrying",url,"\n\n")
							retry_count+=1
					if retry_count>=3:
							print("skip this url after 3 retries",url,"\n\n")
							break
async def check_url_helper_clean(session, url):
    try:
        async with sem:
            async with session.get(
                url.strip(),
                timeout=TIMEOUT,
                allow_redirects=True
            ) as resp:
                return url, resp.status
    except Exception:
      return url, None
async def maincheckalive(INPUT_FILE="jscleanurlsecret.txt",OUTPUT_ALIVE="jscleanurlalive.txt",TIMEOUT=10):
    async with aiofiles.open(INPUT_FILE, "r") as f:
        urls = await f.readlines()

    timeout = aiohttp.ClientTimeout(total=TIMEOUT)
    connector = aiohttp.TCPConnector(ssl=False)

    async with aiohttp.ClientSession(
        timeout=timeout,
        connector=connector
    ) as session:

        tasks = [check_url_helper_clean(session, url) for url in urls]
        results = await asyncio.gather(*tasks)

    async with aiofiles.open(OUTPUT_ALIVE, "w") as alive:
        for url, status in results:
            if status == 200:
                await alive.write(url)

def getjsurlclean(input_file="url.txt",domain=None):
	start=time.time()
	#filterjsurl(input_file,domain)
	#asyncio.run(checkurlstatus("jscleanurlsecret.txt",domain,"jscleanurlalive.txt"))
	
	asyncio.run(maincheckalive())
	print("end checking aliveness, elapsed time=", time.time()-start,"seconds")



#asyncio.run(main())
def countvulntocsv(input_file="sensitive_content_found.txt",output_file="sensitive_content_count.csv"):
	INPUT_FILE = input_file
	OUTPUT_FILE = output_file
	CATEGORIES = [
		"SPII",
		"Database_or_Configuration_Leak",
		"File_Log_Leak",
		"Credentials",
		"Contact_SPII",
		"phone_number",
	]
	# regex patterns
	re_url = re.compile(r"^URL:\s+(.*)")
	re_finding = re.compile(r"--\|\>\s+([A-Za-z_ ]+)\s+->>")

	results = []
	current = None

	with open(INPUT_FILE, "r", encoding="utf-8", errors="ignore") as f:
		for line in f:
			line = line.strip()

			# new URL block
			m_url = re_url.match(line)
			if m_url:
				if current:
					results.append(current)

				current = {
					"url": m_url.group(1),
					**{cat: 0 for cat in CATEGORIES}
				}
				continue

			if not current:
				continue

			# finding line
			m_find = re_finding.search(line)
			if m_find:
				raw_type = m_find.group(1).strip()

				# normalize naming insanity
				if raw_type.lower().startswith("phone"):
					key = "phone_number"
				else:
					key = raw_type

				if key in current:
					current[key] += 1

			# end marker
			if line.startswith("========[END URL CONTENT]=<>==<>="):
				results.append(current)
				current = None

	# write CSV
	with open(OUTPUT_FILE, "w", newline="", encoding="utf-8") as csvfile:
		writer = csv.DictWriter(
			csvfile,
			fieldnames=["url"] + CATEGORIES
		)
		writer.writeheader()
		writer.writerows(results)