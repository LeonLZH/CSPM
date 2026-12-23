"""Evidence for selected AWS resource policy types."""

from .core import AWS_ERRORS, paginate, read_optional
from .iam import policy_statements, resource_policy_observation
from .storage import assess_buckets


def assess_resource_policies(ctx, rule):
    try:
        assess_buckets(ctx, rule)
    except AWS_ERRORS as exc:
        ctx.error(rule, "global", "inventory:s3-bucket-policy", exc)

    def assess_region(ctx, region):
        for service, operation, collection, identifier, resource_type, check, kwargs in (
            ("sqs", "list_queues", "QueueUrls", None, "sqs-queue", queue_policy,
             {"PaginationConfig": {"PageSize": 1000}}),
            ("sns", "list_topics", "Topics", "TopicArn", "sns-topic", topic_policy, {}),
            ("lambda", "list_functions", "Functions", "FunctionArn", "lambda-function", function_policy, {}),
        ):
            inventory = f"inventory:{resource_type}:{region}"
            try:
                client = ctx.client(service, region)
                found = False
                for item in paginate(client, operation, collection, **kwargs):
                    found = True
                    target = item[identifier] if identifier else item
                    ctx.run(rule, region, target, check, client, target, resource_type=resource_type)
                if not found:
                    ctx.empty(rule, region, f"{service}.{operation}", resource=inventory,
                              resource_type=resource_type)
            except AWS_ERRORS as exc:
                ctx.error(rule, region, inventory, exc, resource_type=resource_type)

    ctx.regional(assess_region, ("sqs", "sns", "lambda"))
    ctx.manual(rule, "global", "inventory:other-resource-policies",
               "Review additional resource policy services, Lambda aliases and versions.",
               {"scanned_services": ["s3", "sqs", "sns", "lambda"], "regional_scope": list(ctx.regions)})


def topic_policy(client, target):
    policy = client.get_topic_attributes(TopicArn=target).get("Attributes", {}).get("Policy")
    return inspect_policy(policy, "sns.get_topic_attributes")


def queue_policy(client, target):
    attributes = client.get_queue_attributes(QueueUrl=target, AttributeNames=["Policy"]).get("Attributes", {})
    return inspect_policy(attributes.get("Policy"), "sqs.get_queue_attributes")


def function_policy(client, target):
    response = read_optional(client.get_policy, "ResourceNotFoundException", FunctionName=target)
    return inspect_policy(response.get("Policy") if response else None, "lambda.get_policy")


def inspect_policy(document, operation):
    return resource_policy_observation(policy_statements(document) if document else [], operation)
