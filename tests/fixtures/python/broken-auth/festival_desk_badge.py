import os

import jwt
from flask import abort, request


class FestivalDesk:
    key = os.environ["FESTIVAL_KEY"]

    def steward(self):
        badge = request.headers.get("X-Badge", "")
        claims = jwt.decode(badge, options={"verify_signature": False})
        if claims.get("role") != "steward":
            abort(403)
        return claims["sub"]

    def meals(self):
        voucher = request.headers.get("X-Voucher", "")
        return jwt.decode(voucher, self.key, algorithms=["RS256"])["meals"]
