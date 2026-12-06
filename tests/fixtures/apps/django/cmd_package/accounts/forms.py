from django import forms


class HostForm(forms.Form):
    host = forms.CharField(max_length=512)
    count = forms.IntegerField(required=False)
    mode = forms.ChoiceField(choices=[("fast", "Fast"), ("slow", "Slow")])
    contact = forms.EmailField()
