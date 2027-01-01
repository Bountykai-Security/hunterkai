@register("users")
class UserView(View):
    @route("/users")
    def get(self, request):
        return request.args

    @staticmethod
    @cache
    def helper(x):
        return x
