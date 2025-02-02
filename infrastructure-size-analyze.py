import argparse
import csv
import os
from collections import defaultdict
from tabulate import tabulate
from number_format import format_number, format_bytes
from read_profiles import generate_basic_info


parser = argparse.ArgumentParser(description='Analyze AWS infrastructure size information.')
parser.add_argument('--input-file', default='workspace/infrastructure-size.csv',
                    help='Input CSV file with metrics. Default: workspace/infrastructure-size.csv')
parser.add_argument('--debug', action='store_true',
                    help='Print debug data from CSV in table format')

args = parser.parse_args()
input_csv_filepath = os.path.expanduser(args.input_file)


def get_basic_info_keys():
    """Get basic info keys from first row of CSV file"""
    with open(input_csv_filepath, mode='r', encoding='utf-8') as file:
        reader = csv.DictReader(file)
        first_row = next(reader)  # Pegar primeira linha do CSV
        return set(generate_basic_info(first_row).keys())


def read_metrics_from_csv():
    """Read and convert metrics from CSV file"""
    metrics = []
    basic_info_keys = get_basic_info_keys()
    
    with open(input_csv_filepath, mode='r', encoding='utf-8') as file:
        reader = csv.DictReader(file)
        for row in reader:
            # Converter strings para números onde apropriado
            converted_row = {}
            for key, value in row.items():
                # Usar basic_info_keys para identificar campos que devem permanecer como string
                converted_row[key] = value if key in basic_info_keys else float(value)
            metrics.append(converted_row)
    return metrics


def get_column_formatters():
    """Define explicitly which columns should use which formatters"""
    bytes_columns = {
        'alb_bytes',
        'cloudfront_bytes',
        'apigateway_bytes'
    }
    
    number_columns = {
        'ec2_running_instances',
        'ec2_created_instances',
        'ec2_ondemand_vcpu',
        'ec2_spot_vcpu',
        'fargate_ondemand_vcpu',
        'fargate_spot_vcpu',
        'ecs_running_tasks',
        'ecs_created_tasks',
        'lambda_functions',
        'lambda_invocations',
        'rds_instances',
        'documentdb_instances',
        'neptune_instances',
        'elasticache_instances',
        'memorydb_instances',
        'rds_connections',
        'alb_requests',
        'cloudfront_requests',
        'apigateway_requests'
    }
    
    return bytes_columns, number_columns


def print_debug_data(metrics):
    """Print debug data from CSV in multiple tables by category"""
    if not metrics:
        print("No data found in CSV file")
        return

    basic_info_keys = get_basic_info_keys()
    bytes_columns, number_columns = get_column_formatters()

    # Definir grupos de colunas por categoria
    compute_cols = ['profile_name', 'account_id', 'ec2_running_instances', 'ec2_created_instances',
                   'ec2_ondemand_vcpu', 'ec2_spot_vcpu', 'fargate_ondemand_vcpu', 'fargate_spot_vcpu']
    
    container_cols = ['profile_name', 'account_id', 'ecs_running_tasks', 'ecs_created_tasks']
    
    lambda_cols = ['profile_name', 'account_id', 'lambda_functions', 'lambda_invocations']
    
    database_cols = ['profile_name', 'account_id', 'rds_instances', 'documentdb_instances',
                    'neptune_instances', 'elasticache_instances', 'memorydb_instances', 'rds_connections']
    
    request_cols = ['profile_name', 'account_id', 'alb_requests', 'cloudfront_requests',
                   'apigateway_requests', 'alb_bytes', 'cloudfront_bytes', 'apigateway_bytes']

    def format_row_data(row, columns):
        """Helper to format row data based on column type"""
        formatted_row = []
        for col in columns:
            value = row[col]
            if col in basic_info_keys:
                formatted_row.append(value)
            elif col in bytes_columns:
                formatted_row.append(format_bytes(float(value)))
            elif col in number_columns:
                formatted_row.append(format_number(float(value)))
            else:
                formatted_row.append(value)
        return formatted_row

    # Gerar dicionário de alinhamentos: esquerda para texto, direita para números
    def get_alignments(columns):
        return [
            'left' if col in basic_info_keys else 'right'
            for col in columns
        ]

    print("\nDebug data from CSV file")
    print("-" * 80)

    # Compute Resources Table
    print("\nCompute Resources:")
    compute_data = [format_row_data(row, compute_cols) for row in metrics]
    print(tabulate(compute_data, headers=compute_cols, tablefmt='grid',
                  colalign=get_alignments(compute_cols)))

    # Container Resources Table
    print("\nContainer Resources:")
    container_data = [format_row_data(row, container_cols) for row in metrics]
    print(tabulate(container_data, headers=container_cols, tablefmt='grid',
                  colalign=get_alignments(container_cols)))

    # Lambda Resources Table
    print("\nLambda Resources:")
    lambda_data = [format_row_data(row, lambda_cols) for row in metrics]
    print(tabulate(lambda_data, headers=lambda_cols, tablefmt='grid',
                  colalign=get_alignments(lambda_cols)))

    # Database Resources Table
    print("\nDatabase Resources:")
    database_data = [format_row_data(row, database_cols) for row in metrics]
    print(tabulate(database_data, headers=database_cols, tablefmt='grid',
                  colalign=get_alignments(database_cols)))

    # Request Metrics Table
    print("\nRequest Metrics:")
    request_data = [format_row_data(row, request_cols) for row in metrics]
    print(tabulate(request_data, headers=request_cols, tablefmt='grid',
                  colalign=get_alignments(request_cols)))


def print_metrics_tables(metrics):
    """Print formatted tables grouping metrics by profile_prefix"""
    # Agrupar métricas por profile_prefix
    prefix_metrics = defaultdict(lambda: defaultdict(float))
    basic_info_keys = get_basic_info_keys()

    for profile in metrics:
        prefix = profile['profile_prefix']
        for metric, value in profile.items():
            if metric not in basic_info_keys:
                prefix_metrics[prefix][metric] += value

    # Preparar tabelas
    compute_headers = ['Prefix', 'EC2 Running', 'EC2 Created', 'EC2 On-Demand vCPUs', 'EC2 Spot vCPUs', 
                      'Fargate On-Demand vCPUs', 'Fargate Spot vCPUs', 'Total vCPUs']
    compute_table = []
    
    container_headers = ['Prefix', 'ECS Running Tasks', 'ECS Created Tasks']
    container_table = []
    
    lambda_headers = ['Prefix', 'Lambda Functions', 'Lambda Invocations']
    lambda_table = []
    
    database_headers = ['Prefix', 'RDS', 'DocumentDB', 'Neptune', 'ElastiCache', 'MemoryDB', 
                       'RDS Connections', 'Total Instances']
    database_table = []
    
    requests_headers = ['Prefix', 'ALB Reqs', 'CF Reqs', 'APIGW Reqs', 'Total Reqs',
                       'ALB Bytes', 'CF Bytes', 'APIGW Bytes', 'Total Bytes']
    requests_table = []

    total_row = defaultdict(float)

    # Preencher tabelas
    for prefix, metrics in prefix_metrics.items():
        # Calcular totais
        vcpu_total = (metrics['ec2_ondemand_vcpu'] + metrics['ec2_spot_vcpu'] + 
                     metrics['fargate_ondemand_vcpu'] + metrics['fargate_spot_vcpu'])
        db_total = (metrics['rds_instances'] + metrics['documentdb_instances'] + 
                   metrics['neptune_instances'] + metrics['elasticache_instances'] + 
                   metrics['memorydb_instances'])
        req_total = (metrics['alb_requests'] + metrics['cloudfront_requests'] + 
                    metrics['apigateway_requests'])
        bytes_total = (metrics['alb_bytes'] + metrics['cloudfront_bytes'] + 
                      metrics['apigateway_bytes'])

        # Compute metrics row
        compute_table.append([
            prefix,
            format_number(metrics['ec2_running_instances']),
            format_number(metrics['ec2_created_instances']),
            format_number(metrics['ec2_ondemand_vcpu']),
            format_number(metrics['ec2_spot_vcpu']),
            format_number(metrics['fargate_ondemand_vcpu']),
            format_number(metrics['fargate_spot_vcpu']),
            format_number(vcpu_total)
        ])

        # Container metrics row
        container_table.append([
            prefix,
            format_number(metrics['ecs_running_tasks']),
            format_number(metrics['ecs_created_tasks'])
        ])

        # Lambda metrics row
        lambda_table.append([
            prefix,
            format_number(metrics['lambda_functions']),
            format_number(metrics['lambda_invocations'])
        ])

        # Database metrics row
        database_table.append([
            prefix,
            format_number(metrics['rds_instances']),
            format_number(metrics['documentdb_instances']),
            format_number(metrics['neptune_instances']),
            format_number(metrics['elasticache_instances']),
            format_number(metrics['memorydb_instances']),
            format_number(metrics['rds_connections']),
            format_number(db_total)
        ])

        # Request metrics row
        requests_table.append([
            prefix,
            format_number(metrics['alb_requests']),
            format_number(metrics['cloudfront_requests']),
            format_number(metrics['apigateway_requests']),
            format_number(req_total),
            format_bytes(metrics['alb_bytes']),
            format_bytes(metrics['cloudfront_bytes']),
            format_bytes(metrics['apigateway_bytes']),
            format_bytes(bytes_total)
        ])

        # Acumular totais
        for key, value in metrics.items():
            total_row[key] += value

    # Adicionar linha de totais em cada tabela
    total_vcpus = (total_row['ec2_ondemand_vcpu'] + total_row['ec2_spot_vcpu'] +
                   total_row['fargate_ondemand_vcpu'] + total_row['fargate_spot_vcpu'])
    total_db = (total_row['rds_instances'] + total_row['documentdb_instances'] +
                total_row['neptune_instances'] + total_row['elasticache_instances'] +
                total_row['memorydb_instances'])
    total_requests = (total_row['alb_requests'] + total_row['cloudfront_requests'] +
                     total_row['apigateway_requests'])
    total_bytes = (total_row['alb_bytes'] + total_row['cloudfront_bytes'] +
                  total_row['apigateway_bytes'])

    # Adicionar totais às tabelas
    compute_table.append([
        'TOTAL',
        format_number(total_row['ec2_running_instances']),
        format_number(total_row['ec2_created_instances']),
        format_number(total_row['ec2_ondemand_vcpu']),
        format_number(total_row['ec2_spot_vcpu']),
        format_number(total_row['fargate_ondemand_vcpu']),
        format_number(total_row['fargate_spot_vcpu']),
        format_number(total_vcpus)
    ])

    container_table.append([
        'TOTAL',
        format_number(total_row['ecs_running_tasks']),
        format_number(total_row['ecs_created_tasks'])
    ])

    lambda_table.append([
        'TOTAL',
        format_number(total_row['lambda_functions']),
        format_number(total_row['lambda_invocations'])
    ])

    database_table.append([
        'TOTAL',
        format_number(total_row['rds_instances']),
        format_number(total_row['documentdb_instances']),
        format_number(total_row['neptune_instances']),
        format_number(total_row['elasticache_instances']),
        format_number(total_row['memorydb_instances']),
        format_number(total_row['rds_connections']),
        format_number(total_db)
    ])

    requests_table.append([
        'TOTAL',
        format_number(total_row['alb_requests']),
        format_number(total_row['cloudfront_requests']),
        format_number(total_row['apigateway_requests']),
        format_number(total_requests),
        format_bytes(total_row['alb_bytes']),
        format_bytes(total_row['cloudfront_bytes']),
        format_bytes(total_row['apigateway_bytes']),
        format_bytes(total_bytes)
    ])

    # Função auxiliar para alinhamento das colunas
    def get_alignments(columns):
        return ['left' if col == 'Prefix' else 'right' for col in columns]

    # Imprimir tabelas com alinhamento correto
    print("\nInfrastructure metrics by profile prefix")
    print("-" * 80)

    print("\nCompute Resources:")
    print(tabulate(compute_table, headers=compute_headers, tablefmt='grid',
                  colalign=get_alignments(compute_headers)))
    
    print("\nContainer Resources:")
    print(tabulate(container_table, headers=container_headers, tablefmt='grid',
                  colalign=get_alignments(container_headers)))

    print("\nLambda Resources:")
    print(tabulate(lambda_table, headers=lambda_headers, tablefmt='grid',
                  colalign=get_alignments(lambda_headers)))
    
    print("\nDatabase Resources:")
    print(tabulate(database_table, headers=database_headers, tablefmt='grid',
                  colalign=get_alignments(database_headers)))
    
    print("\nRequest Metrics:")
    print(tabulate(requests_table, headers=requests_headers, tablefmt='grid',
                  colalign=get_alignments(requests_headers)))


if __name__ == "__main__":
    metrics = read_metrics_from_csv()
    
    if args.debug:
        print_debug_data(metrics)
    else:
        print_metrics_tables(metrics)
