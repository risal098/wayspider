from modules.fetch import *
from modules.features import *
from plugins.ocrpdf import *
from plugins.secjsfind import *
from plugins.subdomain import *
from plugins.urlparameter import *
from plugins.wpleak import *
from modules.content_keyword import *
from modules.continue_progress import *
import json
import os
import argparse
import ast
import time

# dump https://web.archive.org/web/20250301002714/https://example.com/

if __name__ == "__main__":

    # just to make it looks cool hehe
    header_text = """\033[91m                                     .__    .___
__  _  _______  ___.__. ____________ |__| __| _/___________
\ \/ \/ /\__  \<   |  |/  ___/\____ \|  |/ __ |/ __ \_  __ \     / _ \\\n \     /  / __ \\___  |\___ \ |  |_> >  / /_/ \  ___/|  | \/    \_\(_)/_/  \033[94m
  \/\_/  (____  / ____/____  >|   __/|__\____ |\___  >__|       _//V\\\\_
              \/\/         \/ |__|           \/    \/            /   \\\033[0m"""
    print(header_text)
    print("ind subdomains,url with params, common lfi and data exposure vulnerability, bypass 403/404 file")
    print("NO SYSTEM IS SAFE!\n\n")
    nasecs_text="""\033[94m@@@@@@@@@@@@@@@@@@@@@@@@@%%@@@@@@@@@@@@@@@@@@@@@@@@@@
@@@@@@@@@@@@@@@@@@@@@%%%%%%@@@@@@@@@@@@@@@@@@@@@@@@@@
@@@@@@@@@@@@@@@@@%%%%%%%%%@@@@@@@@%%@@@@@@@@@@@@@@@@@
@@@@@@@@@@%%%%%%%%%%%%%%%@@@@@@@@@%%%%%%%%%@@@@@@@@@@
@@@@@%%%%%%%%%%%%%%%%%%%%@@@@@@@@%%%%%%%%%%%%%%%@@@@@
@@@@@%%%%%%%%%%%%%%%%%%%@@@%@@@@%%@@%%%%%%%%%%%@@@@@@
@@@@@%%%%%%%%%%%%%%%%%%%%##@@@@@@@@%%%%%%%%%%%%@@@@@@
@@@@@%%%%%%%%%%%%%%%%%%%#+*@@@@@@@%*+**%%%%%%%%@@@@@@
@@@@@%%%%%%%%*+*%%%%%%%#*+%@@@@@@%*++++*%%%%%%%@@@@@@
@@@@@%%%%%%%#+++*%%%%%%*+#@@@@@@@#+++++*#%%%%%%@@@@@@
@@@@@%%%%%%%+++++*%%%%#++%%%%@@@%*+**++*#%%%%%%@@@@@@
@@@@@@%%%%%*++*++*#%%%+++*#%%@@%*++**++*#%%%%%%@@@@@@
@@@@@@%%%%#++*#*++*%%*++*#%%@@@#++*##++*#%%%%%@@@@@@@
@@@@@@%%%%++*#%#++*##+++*#%%@@%*+++**++*#%%%%%@@@@@@@
@@@@@@@%%*++*#%%*++++++*#%%%@%*++++++++*#%%%%%@@@@@@@
@@@@@@@%#++*#%%%%#+++++*#%%@@%*+++**#++*#%%%%@@@@@@@@
@@@@@@@@#**#%%%%%%#**###%%%@%#*++*#%%%++*%%%%@@@@@@@@
@@@@@@@@%%%%%%%%%%%%%%%%%%%%%#++*#%%%%*+*#%%@@@@@@@@@
@@@@@@@@@%%%%%%%%%%%%%%%%%%%%#++*#%%%%%**#%@@@@@@@@@@
@@@@@@@@@@%%%%%%%%%%%%%%%%%%%%#*#%%%%%%%#%%@@@@@@@@@@
@@@@@@@@@@@%%%%%%%%##%%%%%%%%%%%##%%%%%%%%@@@@@@@@@@@
@@@@@@@@@@@@%%%%%#+*#+*=**#+**#+###%%%%%@@@@@@@@@@@@@
@@@@@@@@@@@@@%%%%#++*#*=*#**#*##==+#%%%@@@@@@@@@@@@@@
@@@@@@@@@@@@@@%%*##+##**###=%%%%*#**%%@@@@@@@@@@@@@@@
@@@@@@@@@@@@@@@%##*#%#=####=###%#+*#%@@@@@@@@@@@@@@@@
@@@@@@@@@@@@@@@@@%%%%%###%%%##%%%%%@@@@@@@@@@@@@@@@@@
@@@@@@@@@@@@@@@@@@@%%%%%%%%%%%%%%@@@@@@@@@@@@@@@@@@@@
@@@@@@@@@@@@@@@@@@@@@@%%%%%%%%%@@@@@@@@@@@@@@@@@@@@@@
@@@@@@@@@@@@@@@@@@@@@@@@@\033[91mNA\033[94m%%%@@@@@@@@@@@@@@@@@@@@@@@@@\033[0m"""

    #print(nasecs_text)
    parser = argparse.ArgumentParser(
        description="tools to find subdomains,url with params, common lfi and data exposure vulnerability, bypass 403/404 file")

    # Add arguments
    parser.add_argument('-d', '--domain', type=str,
                        help='domain for enumeration, e.g example.com', dest="domain")
    parser.add_argument('-e', '--expression-sensitive', type=str,
                        help='find spesific url that contain the expressions, argument must be python tuple like, e.g \'(".env",".pdf",".sql","eyJ")\'', dest="exp_sens")
    parser.add_argument('-i', '--expression-non-sensitive', type=str,
                        help='find spesific url that contain the non sensitive expressions, argument must be python tuple like, e.g \'("john-doe","social security","userid","token")\'', dest="exp_non_sens")
    parser.add_argument('-b', '--bypass', type=str,
                        help='bypass 403,404 and any restriction by fetching 200 status on wayback storage')
    parser.add_argument('-m', '--match-bypass', type=str,
                        help='check if url exist in bypass list also request in internet, and will generate bypass/wayback to check')
    parser.add_argument('-f', '--filter-automate', type=int,
                        help='filter url for automate processing, supported extension: .pdf,.sql,.txt,.xlsx,.docx,.log,.LOG ' \
                        '\n 1: basic supported extension \n 2: additional heuristic keywords for sensitive data exposure' \
                        ' \n 3: case 2 with special pdf name pattern ')
   # parser.add_argument('--f1',  action="store_true",
   #                     help='filter url for automate processing, but with additional heuristic keywords, supported extension: .pdf,.sql,.txt,.xlsx,.docx,.log,.LOG ')
    parser.add_argument('--f-all', type=int,
                        help='filter url for automate processing without excluded keyword, supported extension: .pdf,.sql,.txt,.xlsx,.docx,.log,.LOG ' \
                        '\n 1: basic supported extension \n 2: additional heuristic keywords for sensitive data exposure' \
                        ' \n 3: case 2 with special pdf name pattern ')
    parser.add_argument('-c', '--check-url', type=str,
                        help='check if url exist in status list and give code to wayback')
    # parser.add_argument('--rc', type=str,
    #                   help='check with regex if url exist in status list and give code to wayback')
    parser.add_argument('-s', '--status-url',  action="store_true",
                        help='show status url')
    parser.add_argument('--cs',  action="store_true",
                        help='check sensitive content keyword in the urls')
    parser.add_argument('--url-param',  action="store_true",
                        help='get url with parameter for fuzzing later')
    parser.add_argument('--sdp',   action="store_true",
                        help='show subdomains with protocol')
    parser.add_argument('--sd',   action="store_true",
                        help='show subdomains ')
    parser.add_argument('-l', '--list', type=str,
                        help='get list of domain in txt file')
    parser.add_argument('--vwp', action="store_true",
                        help='validate wp content and wp include')                                                
    parser.add_argument('--about', action="store_true",
                        help='about this tool')
    parser.add_argument('--jsscleanurl', action="store_true",
                        help='filter out js url to be cleaner, and compatible for secret finder feature')
    parser.add_argument('--jsalive', action="store_true",
                        help=' it will check name and status code 200')
    parser.add_argument('--jssecret', action="store_true",
                        help='find secret in js files from cleaned js url list')
    parser.add_argument('--reset-continue-all', action="store_true",
                        help='reset all continue progress to start from beginning')

    args = parser.parse_args()

    # target variable to save the program arguments
    domain = args.domain
    regex_check = None  # args.rc
    bypass = args.bypass
    check = args.check_url
    listfile = args.list
    # subdomains=args.subdomains
    filter_automate = args.filter_automate
    #filter_automate2 = args.f1
    check_sensitive = args.cs
    match_bypass = args.match_bypass
    user_exp_sens = list(ast.literal_eval(args.exp_sens)
                         ) if args.exp_sens else []
    user_exp_non_sens = list(ast.literal_eval(
        args.exp_non_sens)) if args.exp_non_sens else []
    urlparam=args.url_param
    js_clean_url=args.jsscleanurl
    js_filter=args.jsalive
    js_secret=args.jssecret
    reset_continue=args.reset_continue_all
    filter_automate_all = args.f_all


   # hardcode expresion for matching (common data/access exposure)


    non_sens_keyword = common_exp_non_sens+user_exp_non_sens
    sens_keyword = common_exp_sens+user_exp_sens

    # naming for file and folders
    rawfilename = "raw.txt"
    urlfilename = "url.txt"
    statusurlfilename = "status.txt"
    bypassfilename = "bypass.txt"
    subdomainfilename = "subdomain.txt"
    subdomainonlyfilename = "subdomainonly.txt"
    non_sens_name = "nonsens.txt"
    sens_name = "sens.txt"
    statusfoundfile = "statusFound.json"
    wpcfile="wpcontent.txt"
    winfile="wpinclude.txt"
    wpjsonfile="wpjson.txt"
    autofile="filtered_auto.txt"
    # keyword status
    keyword_status = {"sens": {}, "nonsens": {}}

    if domain:
        process_domain(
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
                    )
    if bypass:
        getUrlFromFile(bypassfilename, bypass)
    if match_bypass:
        matchBypass(bypassfilename, match_bypass)
    if check:
        getUrlFromFile(statusurlfilename, check)
    if regex_check:
        getUrlRegexFromFile(statusurlfilename, check)
    if args.status_url:
        showStatus(statusfoundfile)
    if args.sdp:
        getSubdomains(subdomainfilename)
    if args.sd:
        getSubdomains(subdomainonlyfilename)
    if args.about:
        print(nasecs_text)
    if args.vwp:
        validatewp(wpcfile)
        validatewp(winfile)
    if listfile:
        with open(listfile, "r", encoding="utf-8") as file:
            while (line := file.readline()):
                domain = line.strip()
                process_domain(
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
                )
    if filter_automate:
        #print("Filtering automate url with option ",filter_automate)
        filter_automate_url(supported_automation_extension_list[filter_automate-1],exclude_keywords)
    if filter_automate_all:
        #print("Filtering automate url with option ",filter_automate_all)
        filter_automate_url(supported_automation_extension_list[filter_automate_all-1])

    if urlparam:
        get_url_param()
    if js_clean_url:
        filterjsurl()
    if js_filter:
        getjsurlclean()
    if reset_continue:
        initContinueJson()
        initContinueCsv()
    try:
        if check_sensitive:
            wayback_url_fetcher(autofile)
        if js_secret:
            jsfindsecret()
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user. auto-saving... Exiting...")
        sys.exit(0)