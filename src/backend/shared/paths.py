# -*- coding: utf-8 -*-
"""Where the app's own files are.

Every folder the app reads data from is named here, once. Modules used to find
these by walking up from their own location ("../../data/assets"), so moving a
module silently broke the walk: the knowledge loaders catch the missing file
and carry on with empty data. A compiled (Nuitka) build keeps each module's
__file__ at the same relative place, so this works there as well.
"""
import os

SRC_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROOT_DIR = os.path.dirname(SRC_DIR)                          # the repository; /app in the image
FRONTEND_DIR = os.path.join(SRC_DIR, "frontend")             # the web page, served at /static
KNOWLEDGE_DIR = os.path.join(SRC_DIR, "backend", "knowledge")
LOGO_DIR = os.path.join(SRC_DIR, "backend", "reports", "logo")
ASSETS_DIR = os.path.join(ROOT_DIR, "data", "assets")        # uploaded logos, report images
PRIVACY_DIR = os.path.join(ROOT_DIR, "data", "privacy")      # attachments of privacy assessments and policies
# The VAPT report's template (reports/vapt_template.py): beside the app, not in git.
VAPT_REPORT_TEMPLATE = os.path.join(ROOT_DIR, "VAPT report Sample.docx")
