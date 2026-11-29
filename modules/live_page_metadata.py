from bs4 import BeautifulSoup


def extract_page_metadata(html):
    soup = BeautifulSoup(html, "html.parser")

    document = soup.find("html")
    description = soup.find(
        "meta", attrs={"name": "description"}
    )
    canonical = soup.find("link", rel="canonical")

    scripts = {
        tag["src"].strip()
        for tag in soup.find_all("script", src=True)
        if tag["src"].strip()
    }

    stylesheets = {
        tag["href"].strip()
        for tag in soup.find_all(
            "link", rel="stylesheet", href=True
        )
        if tag["href"].strip()
    }

    return {
        "language": document.get("lang") if document else None,
        "description": description.get("content") if description else None,
        "canonical_url": canonical.get("href") if canonical else None,
        "unique_script_references": len(scripts),
        "unique_stylesheet_references": len(stylesheets),
        "meta_csp_present": any(
            str(tag.get("http-equiv", "")).lower()
            == "content-security-policy"
            for tag in soup.find_all("meta")
        )
    }
