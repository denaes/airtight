from setuptools import setup, find_packages

# Normal declarative setup without cmdclass hooks
setup(
    name="safe-pkg-1",
    version="1.0.0",
    packages=find_packages(),
)

# Custom build_py only (not install/develop/egg_info)
setup(name="safe-pkg-2", cmdclass={"build_py": object})

# Custom sdist hook only
setup(name="safe-pkg-3", cmdclass={"sdist": object})

# Comment mentioning cmdclass install
# Example: cmdclass={"install": CustomInstall}

# Normal metadata strings
description = "Uses setuptools safely"
