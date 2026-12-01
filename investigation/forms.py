from django import forms
from django.core.validators import URLValidator
from django.core.exceptions import ValidationError


class URLAnalysisForm(forms.Form):
    url = forms.CharField(
        label='Target URL',
        max_length=2048,
        widget=forms.TextInput(attrs={
            'class': 'form-control cyber-input',
            'placeholder': 'https://suspicious-site.example/login',
            'autocomplete': 'off',
            'spellcheck': 'false',
        }),
    )

    def clean_url(self):
        url = self.cleaned_data['url'].strip()
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url

        validator = URLValidator()
        try:
            validator(url)
        except ValidationError:
            raise ValidationError('Enter a valid URL.')

        return url


from django.contrib.auth.models import User

class UserProfileForm(forms.ModelForm):
    class Meta:
        model = User
        fields = ['first_name', 'last_name', 'email']
        widgets = {
            'first_name': forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'First Name'}),
            'last_name': forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'Last Name'}),
            'email': forms.EmailInput(attrs={'class': 'form-control', 'placeholder': 'Email Address'}),
        }


from .models import ContactMessage

class ContactForm(forms.ModelForm):
    class Meta:
        model = ContactMessage
        fields = ['name', 'email', 'subject', 'message']
        widgets = {
            'name': forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'Your Full Name'}),
            'email': forms.EmailInput(attrs={'class': 'form-control', 'placeholder': 'Your Email Address'}),
            'subject': forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'Message Subject'}),
            'message': forms.Textarea(attrs={'class': 'form-control', 'placeholder': 'Write your message here...', 'rows': 5}),
        }

