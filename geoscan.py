#! /usr/bin/env python3

"""
GeoScan: Find Usernames Across Georgian Digital Networks

This module contains the main logic to search for usernames across
Georgian social networks and popular digital platforms.
"""

import sys
import csv
import signal
import pandas as pd
import os
import re
from argparse import ArgumentParser, RawDescriptionHelpFormatter
from json import loads as json_loads
from time import monotonic
from typing import Optional

import requests
from requests_futures.sessions import FuturesSession
from colorama import init
from argparse import ArgumentTypeError

# Project information
__version__ = "1.0"
__shortname__ = "GeoScan"
__longname__ = "GeoScan - Georgia Digital Intelligence"

class GeoScanFuturesSession(FuturesSession):
    def request(self, method, url, hooks=None, *args, **kwargs):
        """Request URL.

        This extends the FuturesSession request method to calculate a response
        time metric to each request.

        It is taken (almost) directly from the following Stack Overflow answer:
        https://github.com/ross/requests-futures#working-in-the-background

        Keyword Arguments:
        self                   -- This object.
        method                 -- String containing method desired for request.
        url                    -- String containing URL for request.
        hooks                  -- Dictionary containing hooks to execute after
                                  request finishes.
        args                   -- Arguments.
        kwargs                 -- Keyword arguments.

        Return Value:
        Request object.
        """
        # Record the start time for the request.
        if hooks is None:
            hooks = {}
        start = monotonic()

        def response_time(resp, *args, **kwargs):
            """Response Time Hook.

            Keyword Arguments:
            resp                   -- Response object.
            args                   -- Arguments.
            kwargs                 -- Keyword arguments.

            Return Value:
            Nothing.
            """
            resp.elapsed = monotonic() - start

            return

        # Install hook to execute when response completes.
        # Make sure that the time measurement hook is first, so we will not
        # track any later hook's execution time.
        try:
            if isinstance(hooks["response"], list):
                hooks["response"].insert(0, response_time)
            elif isinstance(hooks["response"], tuple):
                # Convert tuple to list and insert time measurement hook first.
                hooks["response"] = list(hooks["response"])
                hooks["response"].insert(0, response_time)
            else:
                # Must have previously contained a single hook function,
                # so convert to list.
                hooks["response"] = [response_time, hooks["response"]]
        except KeyError:
            # No response hook was already defined, so install it ourselves.
            hooks["response"] = [response_time]

        return super(GeoScanFuturesSession, self).request(
            method, url, hooks=hooks, *args, **kwargs
        )


def get_response(request_future, error_type, social_network):
    # Default for Response object if some failure occurs.
    response = None

    error_context = "General Unknown Error"
    exception_text = None
    try:
        response = request_future.result()
        if response.status_code:
            # Status code exists in response object
            error_context = None
    except requests.exceptions.HTTPError as errh:
        error_context = "HTTP Error"
        exception_text = str(errh)
    except requests.exceptions.ProxyError as errp:
        error_context = "Proxy Error"
        exception_text = str(errp)
    except requests.exceptions.ConnectionError as errc:
        error_context = "Error Connecting"
        exception_text = str(errc)
    except requests.exceptions.Timeout as errt:
        error_context = "Timeout Error"
        exception_text = str(errt)
    except requests.exceptions.RequestException as err:
        error_context = "Unknown Error"
        exception_text = str(err)

    return response, error_context, exception_text


def interpolate_string(input_object, username):
    if isinstance(input_object, str):
        return input_object.replace("{}", username)
    elif isinstance(input_object, dict):
        return {k: interpolate_string(v, username) for k, v in input_object.items()}
    elif isinstance(input_object, list):
        return [interpolate_string(i, username) for i in input_object]
    return input_object


def check_for_parameter(username):
    """checks if {?} exists in the username
    if exist it means that geoscan is looking for more multiple username"""
    return "{?}" in username


checksymbols = ["_", "-", "."]


def multiple_usernames(username):
    """replace the parameter with with symbols and return a list of usernames"""
    allUsernames = []
    for i in checksymbols:
        allUsernames.append(username.replace("{?}", i))
    return allUsernames


# Query status enumeration
class QueryStatus:
    """Query Status Enumeration."""

    CLAIMED = "Claimed"
    AVAILABLE = "Available"
    UNKNOWN = "Unknown"
    ILLEGAL = "Illegal"
    WAF = "WAF"


class QueryResult:
    """Query Result Object."""

    def __init__(
        self,
        username: str,
        site_name: str,
        site_url_user: str,
        status: QueryStatus,
        query_time: Optional[float] = None,
        context: Optional[str] = None,
    ):
        """Create Query Result Object.

        Keyword Arguments:
        username               -- String indicating username that was queried.
        site_name              -- String indicating which site were queried.
        site_url_user          -- String indicating URL constructed for username.
        status                 -- QueryStatus object indicating results of query.
        query_time             -- Float indicating how many seconds the query took.
        context                -- String indicating additional context for the result.
        """

        self.username = username
        self.site_name = site_name
        self.site_url_user = site_url_user
        self.status = status
        self.query_time = query_time
        self.context = context

    def __str__(self):
        """Convert Object To String.

        Returns:
        String representation of the object.
        """

        status_value = self.status
        if isinstance(self.status, QueryStatus):
            status_value = self.status.value

        return (
            f"[GE] {self.site_name}: {status_value}"
        )


class QueryNotify:
    """Query Notify Object.

    Base class that describes the interface used for notifying the caller about
    query results.  Other classes can be derived from this that implement the
    'update' method in various ways (e.g., writing to a file, writing to a
    database, etc.).
    """

    def __init__(self, result=None):
        """Create Query Notify Object.

        Keyword Arguments:
        self                   -- This object.
        result                 -- Object containing the latest query result.
        """

        return

    def start(self, username: str) -> None:
        """Notify Start.

        Notify that a query is starting.

        Keyword Arguments:
        username               -- String containing username that will be queried.
        """

        self.target_username = username
        print(f"[*] Searching for username '{self.target_username}' across Georgian digital networks...")
        return

    def update(self, result: QueryResult) -> None:
        """Notify Update.

        Notify about a query result.

        Keyword Arguments:
        result                 -- QueryResult object containing the result.
        """

        return

    def finish(self, username: str) -> None:
        """Notify Finish.

        Notify that a query has finished.

        Keyword Arguments:
        username               -- String containing username that was queried.
        """

        return

    def __str__(self):
        """Convert Object To String.

        Returns:
        String representation of the object.
        """

        return "Generic Query Notify Object"


class QueryNotifyPrint(QueryNotify):
    """Query Notify Print Object.

    Query notify class that prints results to the terminal.
    """

    def __init__(self, result=None, verbose: bool = False, print_all: bool = False, browse: bool = False):
        """Create Query Notify Print Object.

        Keyword Arguments:
        self                   -- This object.
        result                 -- Object containing the latest query result.
        verbose                -- Boolean indicating whether to give verbose output.
        print_all              -- Boolean indicating whether to print results for all sites.
        browse                 -- Boolean indicating whether to open found results in a browser.
        """

        super().__init__(result)
        self.verbose = verbose
        self.print_all = print_all
        self.browse = browse
        self.target_username = 'unknown'

        return

    def start(self, username: str) -> None:
        """Notify Start.

        Notify that a query is starting.

        Keyword Arguments:
        username               -- String containing username that will be queried.
        """

        self.target_username = username
        print(f"[*] Searching for username '{self.target_username}' across Georgian digital networks...")
        return

    def update(self, result: QueryResult) -> None:
        """Notify Update.

        Notify about a query result.

        Keyword Arguments:
        result                 -- QueryResult object containing the result.
        """

        self.result = result

        # Output to the terminal is desired.
        if result.status == QueryStatus.CLAIMED:
            self.__print_result_found()
        elif result.status == QueryStatus.AVAILABLE:
            if self.print_all:
                self.__print_result_not_found()
        elif result.status == QueryStatus.WAF:
            self.__print_result_waf()
        elif result.status == QueryStatus.ILLEGAL:
            self.__print_result_illegal()
        else:
            self.__print_result_unknown()

        return

    def finish(self, username: str) -> None:
        """Notify Finish.

        Notify that a query has finished.

        Keyword Arguments:
        username               -- String containing username that was queried.
        """

        return

    def __print_result_found(self) -> None:
        """Print Found Result.

        Print the query result to the terminal.

        Keyword Arguments:
        self                   -- This object.
        """

        print(self.result)
        print(f"\t{self.result.site_url_user}")
        if self.verbose:
            print(
                f"\tResponse time: {self.result.query_time:.2f}s" if self.result.query_time else "\tResponse time: N/A"
            )
        if self.browse:
            import webbrowser
            webbrowser.open(self.result.site_url_user)

        return

    def __print_result_not_found(self) -> None:
        """Print Not Found Result.

        Print that the username was not found on the site.

        Keyword Arguments:
        self                   -- This object.
        """

        url = self.result.site_url_user
        print(f"[GE] {self.result.site_name}: Not Found!")

        return

    def __print_result_waf(self) -> None:
        """Print WAF Result.

        Print that the site blocked the request with a WAF.

        Keyword Arguments:
        self                   -- This object.
        """

        url = self.result.site_url_user
        print(f"[GE] {self.result.site_name}: Blocked by WAF!")

        return

    def __print_result_illegal(self) -> None:
        """Print Illegal Result.

        Print that the username is not allowed on the site.

        Keyword Arguments:
        self                   -- This object.
        """

        url = self.result.site_url_user
        print(f"[GE] {self.result.site_name}: Illegal Username Format!")

        return

    def __print_result_unknown(self) -> None:
        """Print Unknown Error Result.

        Print that an unknown error occurred.

        Keyword Arguments:
        self                   -- This object.
        """

        url = self.result.site_url_user
        print(f"[GE] {self.result.site_name}: Unknown Error!")

        return


class SitesInformation:
    """Sites Information Class.

    Contains information about all supported sites.
    """

    def __init__(self, data_file_path: Optional[str] = None, honor_exclusions: bool = True, do_not_exclude: list = []):
        """Create Sites Information Object.

        Keyword Arguments:
        self                   -- This object.
        data_file_path         -- Path to data file containing site data.
        honor_exclusions       -- Boolean indicating whether to honor exclusions.
        do_not_exclude         -- List of sites to not exclude.
        """

        if data_file_path is None:
            # Use the bundled data file
            data_file_path = os.path.join(os.path.dirname(__file__), "geoscan_core", "geoscan_engine", "resources", "data.json")

        self.sites = {}
        
        try:
            with open(data_file_path, "r", encoding="utf-8") as file:
                site_data = json_loads(file.read())
        except Exception as error:
            print(f"ERROR:  {error}")
            sys.exit(1)

        # Load all site data
        for site_name, site_info in site_data.items():
            if site_name == "$schema":
                continue
            
            # Check if site should be excluded
            if honor_exclusions and site_info.get("isNSFW", False) and site_name not in do_not_exclude:
                continue
                
            self.sites[site_name] = site_info

        return

    def remove_nsfw_sites(self, do_not_remove: list = []):
        """Remove NSFW Sites.

        Remove all NSFW sites from the list.

        Keyword Arguments:
        self                   -- This object.
        do_not_remove          -- List of sites to not remove.
        """

        sites_to_remove = []
        for site_name, site_info in self.sites.items():
            if site_info.get("isNSFW", False) and site_name not in do_not_remove:
                sites_to_remove.append(site_name)

        for site_name in sites_to_remove:
            del self.sites[site_name]

        return

    def __iter__(self):
        """Iterator.

        Returns:
        Iterator for the sites.
        """

        for site_name, site_info in self.sites.items():
            yield SiteInformation(site_name, site_info)

        return

    def __len__(self):
        """Length.

        Returns:
        Number of sites.
        """

        return len(self.sites)


class SiteInformation:
    """Site Information Class.

    Contains information about a specific site.
    """

    def __init__(self, name: str, information: dict):
        """Create Site Information Object.

        Keyword Arguments:
        self                   -- This object.
        name                   -- String containing site name.
        information            -- Dictionary containing site information.
        """

        self.name = name
        self.information = information

        return

    def __str__(self):
        """Convert Object To String.

        Returns:
        String representation of the object.
        """

        return f"{self.name}: {self.information}"


def geoscan(
    username: str,
    site_data: dict[str, dict[str, str]],
    query_notify: QueryNotify,
    dump_response: bool = False,
    proxy: Optional[str] = None,
    timeout: int = 60,
) -> dict[str, dict[str, str | QueryResult]]:
    """Run GeoScan Analysis.

    Checks for existence of username on various Georgian social media sites.

    Keyword Arguments:
    username               -- String indicating username that report
                              should be created against.
    site_data              -- Dictionary containing all of the site data.
    query_notify           -- Object with base type of QueryNotify().
                              This will be used to notify the caller about
                              query results.
    proxy                  -- String indicating the proxy URL
    timeout                -- Time in seconds to wait before timing out request.
                              Default is 60 seconds.

    Return Value:
    Dictionary containing results from report. Key of dictionary is the name
    of the social network site, and the value is another dictionary with
    the following keys:
        url_main:      URL of main site.
        url_user:      URL of user on site (if account exists).
        status:        QueryResult() object indicating results of test for
                       account existence.
        http_status:   HTTP status code of query which checked for existence on
                       site.
        response_text: Text that came back from request.  May be None if
                       there was an HTTP error when checking for existence.
    """

    # Notify caller that we are starting the query.
    query_notify.start(username)

    # Normal requests
    underlying_session = requests.session()

    # Limit number of workers to 20.
    # This is probably vastly overkill.
    if len(site_data) >= 20:
        max_workers = 20
    else:
        max_workers = len(site_data)

    # Create multi-threaded session for all requests.
    session = GeoScanFuturesSession(
        max_workers=max_workers, session=underlying_session
    )

    # Results from analysis of all sites
    results_total = {}

    # First create futures for all requests. This allows for the requests to run in parallel
    for social_network, net_info in site_data.items():
        # Results from analysis of this specific site
        results_site = {"url_main": net_info.get("urlMain")}

        # Record URL of main site

        # A user agent is needed because some sites don't return the correct
        # information since they think that we are bots (Which we actually are...)
        headers = {
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:129.0) Gecko/20100101 Firefox/129.0",
        }

        if "headers" in net_info:
            # Override/append any extra headers required by a given site.
            headers.update(net_info["headers"])

        # URL of user on site (if it exists)
        url = interpolate_string(net_info["url"], username.replace(' ', '%20'))

        # Don't make request if username is invalid for the site
        regex_check = net_info.get("regexCheck")
        if regex_check and re.search(regex_check, username) is None:
            # No need to do the check at the site: this username is not allowed.
            results_site["status"] = QueryResult(
                username, social_network, url, QueryStatus.ILLEGAL
            )
            results_site["url_user"] = ""
            results_site["http_status"] = ""
            results_site["response_text"] = ""
            query_notify.update(results_site["status"])
        else:
            # URL of user on site (if it exists)
            results_site["url_user"] = url
            url_probe = net_info.get("urlProbe")
            request_method = net_info.get("request_method")
            request_payload = net_info.get("request_payload")
            request = None

            if request_method is not None:
                if request_method == "GET":
                    request = session.get
                elif request_method == "HEAD":
                    request = session.head
                elif request_method == "POST":
                    request = session.post
                elif request_method == "PUT":
                    request = session.put
                else:
                    raise RuntimeError(f"Unsupported request_method for {url}")

            if request_payload is not None:
                request_payload = interpolate_string(request_payload, username)

            if url_probe is None:
                # Probe URL is normal one seen by people out on the web.
                url_probe = url
            else:
                # There is a special URL for probing existence separate
                # from where the user profile normally can be found.
                url_probe = interpolate_string(url_probe, username)

            if request is None:
                if net_info["errorType"] == "status_code":
                    # In most cases when we are detecting by status code,
                    # it is not necessary to get the entire body:  we can
                    # detect fine with just the HEAD response.
                    request = session.head
                else:
                    # Either this detect method needs the content associated
                    # with the GET response, or this specific website will
                    # not respond properly unless we request the whole page.
                    request = session.get

            if net_info["errorType"] == "response_url":
                # Site forwards request to a different URL if username not
                # found.  Disallow the redirect so we can capture the
                # http status from the original URL request.
                allow_redirects = False
            else:
                # Allow whatever redirect that the site wants to do.
                # The final result of the request will be what is available.
                allow_redirects = True

            # This future starts running the request in a new thread, doesn't block the main thread
            if proxy is not None:
                proxies = {"http": proxy, "https": proxy}
                future = request(
                    url=url_probe,
                    headers=headers,
                    proxies=proxies,
                    allow_redirects=allow_redirects,
                    timeout=timeout,
                    json=request_payload,
                )
            else:
                future = request(
                    url=url_probe,
                    headers=headers,
                    allow_redirects=allow_redirects,
                    timeout=timeout,
                    json=request_payload,
                )

            # Store future in data for access later
            net_info["request_future"] = future

        # Add this site's results into final dictionary with all the other results.
        results_total[social_network] = results_site

    # Open the file containing account links
    for social_network, net_info in site_data.items():
        # Retrieve results again
        results_site = results_total.get(social_network)

        # Retrieve other site information again
        url = results_site.get("url_user")
        status = results_site.get("status")
        if status is not None:
            # We have already determined the user doesn't exist here
            continue

        # Get the expected error type
        error_type = net_info["errorType"]
        if isinstance(error_type, str):
            error_type: list[str] = [error_type]

        # Retrieve future and ensure it has finished
        future = net_info["request_future"]
        r, error_text, exception_text = get_response(
            request_future=future, error_type=error_type, social_network=social_network
        )

        # Get response time for response of our request.
        try:
            response_time = r.elapsed
        except AttributeError:
            response_time = None

        # Attempt to get request information
        try:
            http_status = r.status_code
        except Exception:
            http_status = "?"
        try:
            response_text = r.text.encode(r.encoding or "UTF-8")
        except Exception:
            response_text = ""

        query_status = QueryStatus.UNKNOWN
        error_context = None

        # As WAFs advance and evolve, they will occasionally block GeoScan and
        # lead to false positives and negatives. Fingerprints should be added
        # here to filter results that fail to bypass WAFs. Fingerprints should
        # be highly targetted. Comment at the end of each fingerprint to
        # indicate target and date fingerprinted.
        WAFHitMsgs = [
            r'.loading-spinner{visibility:hidden}body.no-js .challenge-running{display:none}body.dark{background-color:#222;color:#d9d9d9}body.dark a{color:#fff}body.dark a:hover{color:#ee730a;text-decoration:underline}body.dark .lds-ring div{border-color:#999 transparent transparent}body.dark .font-red{color:#b20f03}body.dark', # 2024-05-13 Cloudflare
            r'<span id="challenge-error-text">', # 2024-11-11 Cloudflare error page
            r'AwsWafIntegration.forceRefreshToken', # 2024-11-11 Cloudfront (AWS)
            r'{return l.onPageView}}),Object.defineProperty(r,"perimeterxIdentifiers",{enumerable:' # 2024-04-09 PerimeterX / Human Security
        ]

        if error_text is not None:
            error_context = error_text

        elif any(hitMsg in r.text for hitMsg in WAFHitMsgs):
            query_status = QueryStatus.WAF

        else:
            if any(errtype not in ["message", "status_code", "response_url"] for errtype in error_type):
                error_context = f"Unknown error type '{error_type}' for {social_network}"
                query_status = QueryStatus.UNKNOWN
            else:
                if "message" in error_type:
                    # error_flag True denotes no error found in the HTML
                    # error_flag False denotes error found in the HTML
                    error_flag = True
                    errors = net_info.get("errorMsg")
                    # errors will hold the error message
                    # it can be string or list
                    # by isinstance method we can detect that
                    # and handle the case for strings as normal procedure
                    # and if its list we can iterate the errors
                    if isinstance(errors, str):
                        # Checks if the error message is in the HTML
                        # if error is present we will set flag to False
                        if errors in r.text:
                            error_flag = False
                    else:
                        # If it's list, it will iterate all the error message
                        for error in errors:
                            if error in r.text:
                                error_flag = False
                                break
                    if error_flag:
                        query_status = QueryStatus.CLAIMED
                    else:
                        query_status = QueryStatus.AVAILABLE

                if "status_code" in error_type and query_status is not QueryStatus.AVAILABLE:
                    error_codes = net_info.get("errorCode")
                    query_status = QueryStatus.CLAIMED

                    # Type consistency, allowing for both singlets and lists in manifest
                    if isinstance(error_codes, int):
                        error_codes = [error_codes]

                    if error_codes is not None and r.status_code in error_codes:
                        query_status = QueryStatus.AVAILABLE
                    elif r.status_code >= 300 or r.status_code < 200:
                        query_status = QueryStatus.AVAILABLE

                if "response_url" in error_type and query_status is not QueryStatus.AVAILABLE:
                    # For this detection method, we have turned off the redirect.
                    # So, there is no need to check the response URL: it will always
                    # match the request.  Instead, we will ensure that the response
                    # code indicates that the request was successful (i.e. no 404, or
                    # forward to some odd redirect).
                    if 200 <= r.status_code < 300:
                        query_status = QueryStatus.CLAIMED
                    else:
                        query_status = QueryStatus.AVAILABLE

        if dump_response:
            print("+++++++++++++++++++++")
            print(f"TARGET NAME   : {social_network}")
            print(f"USERNAME      : {username}")
            print(f"TARGET URL    : {url}")
            print(f"TEST METHOD   : {error_type}")
            try:
                print(f"STATUS CODES  : {net_info['errorCode']}")
            except KeyError:
                pass
            print("Results...")
            try:
                print(f"RESPONSE CODE : {r.status_code}")
            except Exception:
                pass
            try:
                print(f"ERROR TEXT    : {net_info['errorMsg']}")
            except KeyError:
                pass
            print(">>>>> BEGIN RESPONSE TEXT")
            try:
                print(r.text)
            except Exception:
                pass
            print("<<<<< END RESPONSE TEXT")
            print("VERDICT       : " + str(query_status))
            print("+++++++++++++++++++++")

        # Notify caller about results of query.
        result: QueryResult = QueryResult(
            username=username,
            site_name=social_network,
            site_url_user=url,
            status=query_status,
            query_time=response_time,
            context=error_context,
        )
        query_notify.update(result)

        # Save status of request
        results_site["status"] = result

        # Save results from request
        results_site["http_status"] = http_status
        results_site["response_text"] = response_text

        # Add this site's results into final dictionary with all of the other results.
        results_total[social_network] = results_site

    return results_total


def timeout_check(value):
    """Check Timeout Argument.

    Checks timeout for validity.

    Keyword Arguments:
    value                  -- Time in seconds to wait before timing out request.

    Return Value:
    Floating point number representing the time (in seconds) that should be
    used for the timeout.

    NOTE:  Will raise an exception if the timeout in invalid.
    """

    float_value = float(value)

    if float_value <= 0:
        raise ArgumentTypeError(
            f"Invalid timeout value: {value}. Timeout must be a positive number."
        )

    return float_value


def handler(signal_received, frame):
    """Exit gracefully without throwing errors

    Source: https://www.devdungeon.com/content/python-catch-sigint-ctrl-c
    """
    sys.exit(0)


def main():
    print("""
    ╔══════════════════════════════════════════════════════════════╗
    ║                                                              ║
    ║    GEOSCAN v1.0 | Georgia Digital Intelligence              ║
    ║                                                              ║
    ║    Focus: Georgia (.GE) and Caucasus region                ║
    ║                                                              ║
    ╚══════════════════════════════════════════════════════════════╝
    """)

    parser = ArgumentParser(
        formatter_class=RawDescriptionHelpFormatter,
        description=f"{__longname__} (Version {__version__})",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{__shortname__} v{__version__}",
        help="Display version information and dependencies.",
    )
    parser.add_argument(
        "--target",
        "-t",
        nargs="+",
        metavar="TARGETS",
        action="store",
        help="One or more usernames to check with Georgian networks. Check similar usernames using {?} (replace to '_', '-', '.').",
    )
    parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        dest="verbose",
        default=False,
        help="Display extra debugging information and metrics.",
    )
    parser.add_argument(
        "--output",
        "-o",
        dest="output",
        help="Save results to specified file in geoscan_results folder.",
    )
    parser.add_argument(
        "--csv",
        action="store_true",
        dest="csv",
        default=False,
        help="Create Comma-Separated Values (CSV) File.",
    )
    parser.add_argument(
        "--xlsx",
        action="store_true",
        dest="xlsx",
        default=False,
        help="Create the standard file for the modern Microsoft Excel spreadsheet (xlsx).",
    )
    parser.add_argument(
        "--site",
        action="append",
        metavar="SITE_NAME",
        dest="site_list",
        default=[],
        help="Limit analysis to just the listed sites. Add multiple options to specify more than one site.",
    )
    parser.add_argument(
        "--proxy",
        "-p",
        metavar="PROXY_URL",
        action="store",
        dest="proxy",
        default=None,
        help="Make requests over a proxy. e.g. socks5://127.0.0.1:1080",
    )
    parser.add_argument(
        "--dump-response",
        action="store_true",
        dest="dump_response",
        default=False,
        help="Dump the HTTP response to stdout for targeted debugging.",
    )
    parser.add_argument(
        "--timeout",
        action="store",
        metavar="TIMEOUT",
        dest="timeout",
        type=timeout_check,
        default=60,
        help="Time (in seconds) to wait for response to requests (Default: 60)",
    )
    parser.add_argument(
        "--print-all",
        action="store_true",
        dest="print_all",
        default=False,
        help="Output sites where the username was not found.",
    )
    parser.add_argument(
        "--print-found",
        action="store_true",
        dest="print_found",
        default=True,
        help="Output sites where the username was found (also if exported as file).",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        dest="no_color",
        default=False,
        help="Don't color terminal output",
    )
    parser.add_argument(
        "--browse",
        "-b",
        action="store_true",
        dest="browse",
        default=False,
        help="Browse to all results on default browser.",
    )
    parser.add_argument(
        "--local",
        "-l",
        action="store_true",
        default=False,
        help="Force the use of the local data.json file.",
    )
    parser.add_argument(
        "--nsfw",
        action="store_true",
        default=False,
        help="Include checking of NSFW sites from default list.",
    )
    parser.add_argument(
        "--txt",
        action="store_true",
        dest="output_txt",
        default=False,
        help="Enable creation of a txt file",
    )
    parser.add_argument(
        "--ignore-exclusions",
        action="store_true",
        dest="ignore_exclusions",
        default=False,
        help="Ignore upstream exclusions (may return more false positives)",
    )

    args = parser.parse_args()

    if not args.target:
        print("Error: --target argument is required. Please specify one or more usernames to search.")
        sys.exit(1)

    # If the user presses CTRL-C, exit gracefully without throwing errors
    signal.signal(signal.SIGINT, handler)

    # Make prompts
    if args.proxy is not None:
        print("Using the proxy: " + args.proxy)

    if args.no_color:
        # Disable color output.
        init(strip=True, convert=False)
    else:
        # Enable color output.
        init(autoreset=True)

    # Create geoscan_results folder if it doesn't exist
    results_dir = "geoscan_results"
    os.makedirs(results_dir, exist_ok=True)

    # Create object with all information about sites we are aware of.
    try:
        if args.local:
            sites = SitesInformation(
                os.path.join(os.path.dirname(__file__), "geoscan_core", "geoscan_engine", "resources", "data.json"),
                honor_exclusions=False,
            )
        else:
            sites = SitesInformation(
                honor_exclusions=not args.ignore_exclusions,
                do_not_exclude=args.site_list,
            )
    except Exception as error:
        print(f"ERROR:  {error}")
        sys.exit(1)

    if not args.nsfw:
        sites.remove_nsfw_sites(do_not_remove=args.site_list)

    # Create original dictionary from SitesInformation() object.
    # Eventually, the rest of the code will be updated to use the new object
    # directly, but this will glue the two pieces together.
    site_data_all = {site.name: site.information for site in sites}
    if args.site_list == []:
        # Not desired to look at a sub-set of sites
        site_data = site_data_all
    else:
        # User desires to selectively run queries on a sub-set of the site list.
        # Make sure that the sites are supported & build up pruned site database.
        site_data = {}
        site_missing = []
        for site in args.site_list:
            counter = 0
            for existing_site in site_data_all:
                if site.lower() == existing_site.lower():
                    site_data[existing_site] = site_data_all[existing_site]
                    counter += 1
            if counter == 0:
                # Build up list of sites not supported for future error message.
                site_missing.append(f"'{site}'")

        if site_missing:
            print(f"Error: Desired sites not found: {', '.join(site_missing)}.")

        if not site_data:
            sys.exit(1)

    # Create notify object for query results.
    query_notify = QueryNotifyPrint(
        result=None, verbose=args.verbose, print_all=args.print_all, browse=args.browse
    )

    # Run report on all specified users.
    all_usernames = []
    for username in args.target:
        if check_for_parameter(username):
            for name in multiple_usernames(username):
                all_usernames.append(name)
        else:
            all_usernames.append(username)
    
    for username in all_usernames:
        results = geoscan(
            username,
            site_data,
            query_notify,
            dump_response=args.dump_response,
            proxy=args.proxy,
            timeout=args.timeout,
        )

        if args.output:
            result_file = os.path.join(results_dir, args.output)
        else:
            result_file = os.path.join(results_dir, f"{username}.txt")

        if args.output_txt:
            with open(result_file, "w", encoding="utf-8") as file:
                exists_counter = 0
                for website_name in results:
                    dictionary = results[website_name]
                    if dictionary.get("status").status == QueryStatus.CLAIMED:
                        exists_counter += 1
                        file.write(dictionary["url_user"] + "\n")
                file.write(f"Total Websites Username Detected On : {exists_counter}\n")


if __name__ == "__main__":
    main()
