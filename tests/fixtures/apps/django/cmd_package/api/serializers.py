from rest_framework import serializers


class RunSerializer(serializers.Serializer):
    host = serializers.CharField(max_length=512)
    count = serializers.IntegerField()
    label = serializers.CharField(required=False)
    level = serializers.ChoiceField(choices=["fast", "slow"])
    contact = serializers.EmailField()
    secret = serializers.CharField(read_only=True)


class JobSerializer(serializers.Serializer):
    command = serializers.CharField()
    priority = serializers.IntegerField(required=False, default=1)
