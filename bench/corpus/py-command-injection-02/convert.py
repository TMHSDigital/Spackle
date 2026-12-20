import os

import runner

UPLOADS = "/srv/uploads"


def to_format(name, fmt):
    src = os.path.join(UPLOADS, name)
    dst = os.path.splitext(src)[0] + "." + fmt.lower()
    runner.run_tool("convert", src, dst)
    return os.path.basename(dst)
