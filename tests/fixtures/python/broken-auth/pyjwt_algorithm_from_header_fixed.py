import jwt


def allotment_holder(plot_token, council_keys):
    holder = jwt.decode(plot_token, options={"verify_signature": False})
    council_key = council_keys[jwt.get_unverified_header(plot_token)["kid"]]
    jwt.decode(plot_token, council_key, algorithms=["ES256"])
    return {"plot": holder["plot"], "holder": holder["sub"]}
