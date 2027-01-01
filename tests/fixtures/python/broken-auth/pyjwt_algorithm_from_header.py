import jwt


def allotment_holder(plot_token, council_key):
    holder = jwt.decode(plot_token, options={"verify_signature": False})
    named = jwt.get_unverified_header(plot_token)["alg"]
    jwt.decode(plot_token, council_key, algorithms=[named])
    return {"plot": holder["plot"], "holder": holder["sub"]}
