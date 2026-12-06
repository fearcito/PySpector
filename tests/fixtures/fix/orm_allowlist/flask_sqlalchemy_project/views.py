from flask import request

from models import Item


def items(session):
    return session.query(Item).order_by(request.args["sort"]).all()


def items_values():
    return Item.query.values_list(request.args["col"])
