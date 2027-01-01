from library.cards import holder_of
from library.shelves import loans_of


def loans_for(card):
    return loans_of(holder_of(card))
