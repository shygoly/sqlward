SELECT
    order_id,
    customer_id,
    order_date,
    gross_amount,
    discount_amount,
    gross_amount - discount_amount AS net_amount
FROM {{ ref('raw_orders') }}
