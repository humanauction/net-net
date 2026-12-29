find . -maxdepth 6  \
  -not -path "./dist/*" \
  -not -path "./.git/*" \
  -not -path "./.git/*" \
  -not -path "./.github/*" \
  -not -path "./build/*" \
  -not -path "./.pytest_cache/*" \
  -not -path "./coverage.*" \
  -not -path "./.venv/*" \
  -not -path "./.venv-netnet/*" \
  -not -path "./.vscode/*" \
  -not -path "./.idea/*" \
  -not -path "./.DS_Store" \
  | sed 's/^\.\///' \
  > project-tree.txt