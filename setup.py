import re
from pathlib import Path

from setuptools import setup, find_packages

# Read (not import) the version so setup never needs the package's
# dependencies installed yet.
_version = re.search(
    r'__version__\s*=\s*"([^"]+)"',
    (Path(__file__).parent / "ot_recon" / "__init__.py").read_text(),
).group(1)

setup(
    name="ot-recon",
    version=_version,
    packages=find_packages(),
    package_data={"ot_recon": ["*.schema.json"], "ot_recon.webapp": ["static/*.html", "static/*.js", "static/*.css"]},
    install_requires=["pyyaml", "rich"],
    extras_require={
        "dev": ["pytest", "pytest-cov"],
        "pdf": ["playwright>=1.49", "pypdf>=5"],
        # wxPython has no universal prebuilt wheel - on Debian/Ubuntu,
        # install it via apt (python3-wxgtk4.0) rather than letting pip
        # try to compile it; see README for details.
        # six is imported by Gooey's GUI modules but is not declared in its
        # package metadata on Python 3.13+.
        "gui": ["gooey==1.0.8.1", "six"],
        # Only needed if cve.live_lookup is enabled (NVD API calls).
        "cve-live": ["requests"],
        # Optional Rockwell tag listing/values via `ot-recon tags`.
        "tags": ["pycomm3>=1.2.14"],
        # Optional localhost web UI (`ot-recon-web`).
        "web": ["flask>=3.0"],
        "monitor": ["psutil>=5.9"],
    },
    entry_points={
        'console_scripts': [
            'ot-recon=ot_recon.main:main',
            'ot-recon-gui=ot_recon.gui:gui_main',
            'ot-recon-web=ot_recon.webapp.server:main',
        ]
    }
)
