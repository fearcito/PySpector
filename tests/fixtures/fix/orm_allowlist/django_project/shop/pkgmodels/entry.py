from django.db import models


class Widget(models.Model):
    pk_code = models.CharField(max_length=10, primary_key=True)
    label = models.CharField(max_length=40)
