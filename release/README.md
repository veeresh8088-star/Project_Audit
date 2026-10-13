# release/

Everything that turns this code into what a customer installs. Not needed to run the app on this machine.

| folder | what is in it |
|---|---|
| `docker/` | the Dockerfiles, the scripts baked into the images, `init.sql` |
| `customer/` | what the customer receives: install, update and patch scripts, their compose files, the install guide |
| `bundle/` | what builds a bundle here: `make_update.bat`, `make_bundle.bat`, `build_customer_bundle.py` and the checks they run |

Run `make_update.bat` or `make_bundle.bat` from this folder or by double-click; both work from the repository root themselves.
